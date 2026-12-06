// Package auth implements Ed25519 device identity parsing, challenge-response
// registration verification, HKDF-SHA256 enrollment redemption, and closed
// allowlist admission rules.
package auth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/monislabs/coordinator/internal/protocol"
)

const (
	// MaxAllowedDevices bounds the closed device allowlist size per coordinator instance.
	MaxAllowedDevices = 128

	// MaxStoredEnrollmentInvitations bounds total persisted invitation records in config.
	MaxStoredEnrollmentInvitations = 64

	// MaxActiveHostEnrollmentInvitations bounds concurrent active invitations per host.
	MaxActiveHostEnrollmentInvitations = 8
)

// Device represents an admitted Ed25519 anchor key, optional ML-DSA-65 post-quantum
// public key (1,952 bytes), and authorized signaling role.
// Standard encoding/json serializes []byte as padded standard base64.
type Device struct {
	PublicKey    []byte `json:"public_key"`
	PQCPublicKey []byte `json:"pqc_public_key,omitempty"`
	Role         uint64 `json:"role"`
}

// ID returns the canonical 64-character lowercase SHA-256 hex device identifier.
func (d Device) ID() string {
	h := sha256.Sum256(d.PublicKey)
	return hex.EncodeToString(h[:])
}

// EnrollmentInvitationRecord stores only a one-way cryptographic verifier (verifier_sha256)
// and bounded lifecycle metadata. Neither token_secret nor redemption_token is ever stored.
type EnrollmentInvitationRecord struct {
	Version             uint64 `json:"version"`
	InvitationID        []byte `json:"invitation_id"`
	DeploymentID        string `json:"deployment_id"`
	ProfileDigest       string `json:"profile_digest"`
	CanonicalOrigin     string `json:"canonical_origin"`
	IntendedRole        uint64 `json:"intended_role"`
	ExpiresAt           uint64 `json:"expires_at"`
	VerifierSHA256      []byte `json:"verifier_sha256"`
	IssuedByDeviceID    string `json:"issued_by_device_id,omitempty"`
	PairingInvitationID []byte `json:"pairing_invitation_id,omitempty"`
	ConsumedAt          uint64 `json:"consumed_at,omitempty"`
	ConsumedByDeviceID  string `json:"consumed_by_device_id,omitempty"`
	ConsumedByPublicKey []byte `json:"consumed_by_public_key,omitempty"`
}

// IDHex returns the 32-character lowercase hexadecimal invitation ID.
func (r EnrollmentInvitationRecord) IDHex() string {
	return hex.EncodeToString(r.InvitationID)
}

// ParsePublicKey decodes a 32-byte Ed25519 public key from standard base64 or 64-char hex.
func ParsePublicKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty public key")
	}
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
			return b, nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be a 32-byte Ed25519 key in standard base64 or 64-character hex")
	}
	return b, nil
}

// ParsePQCPublicKey decodes an optional 1,952-byte ML-DSA-65 public key from standard base64 or hex.
func ParsePQCPublicKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) == protocol.MLDSA65PublicKeySize*2 {
		if b, err := hex.DecodeString(trimmed); err == nil && protocol.ValidMLDSA65PublicKey(b) {
			return b, nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || !protocol.ValidMLDSA65PublicKey(b) {
		return nil, errors.New("pqc public key must be a valid 1952-byte ML-DSA-65 key in standard base64 or hex")
	}
	return b, nil
}

// ParseRole parses "host" ("1", "mac") or "client" ("2", "iphone", "ipad", "ios").
func ParseRole(raw string) (uint64, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "host", "mac":
		return protocol.HostRole, nil
	case "2", "client", "iphone", "ipad", "ios":
		return protocol.ClientRole, nil
	default:
		return 0, errors.New("role must be host (1) or client (2)")
	}
}

// FormatRole returns the canonical role name ("host" or "client").
func FormatRole(role uint64) string {
	switch role {
	case protocol.HostRole:
		return "host"
	case protocol.ClientRole:
		return "client"
	default:
		return "unknown"
	}
}

// ParseInvitationID decodes a 16-byte invitation ID from 32-char hex or standard base64.
func ParseInvitationID(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty invitation_id")
	}
	if len(trimmed) == 32 {
		if b, err := hex.DecodeString(strings.ToLower(trimmed)); err == nil && len(b) == 16 {
			return b, nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(b) != 16 {
		return nil, errors.New("invitation_id must be a 16-byte ID in 32-character hex or standard base64")
	}
	return b, nil
}

// RegistrationInput constructs the canonical byte sequence bound to a one-use connection
// challenge, deployment audience, device public key(s), and authorized role.
func RegistrationInput(c protocol.Challenge, d Device) []byte {
	b := protocol.NewCanonical(protocol.RegistrationDomainTag)
	b.Number(c.Version)
	b.Text(c.Audience)
	b.Blob(c.Nonce)
	b.Number(uint64(c.ExpiresAt))
	b.Blob(d.PublicKey)
	b.Number(d.Role)
	if len(d.PQCPublicKey) > 0 {
		b.Blob(d.PQCPublicKey)
	}
	return b
}

// VerifyRegistration verifies a device's Ed25519 (and optional ML-DSA-65) challenge-response signature(s).
func VerifyRegistration(c protocol.Challenge, d Device, sig []byte, now time.Time) bool {
	return VerifyHybridRegistration(c, d, sig, nil, now)
}

// VerifyHybridRegistration verifies Ed25519 and, when d.PQCPublicKey or pqcSig is present, ML-DSA-65.
func VerifyHybridRegistration(c protocol.Challenge, d Device, sig, pqcSig []byte, now time.Time) bool {
	if now.Unix() >= c.ExpiresAt || len(d.PublicKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	sigInput := RegistrationInput(c, d)
	if !ed25519.Verify(d.PublicKey, sigInput, sig) {
		return false
	}
	if len(d.PQCPublicKey) > 0 || len(pqcSig) > 0 {
		return protocol.VerifyMLDSA65(d.PQCPublicKey, sigInput, pqcSig)
	}
	return true
}

// DeriveEnrollmentRedemptionToken derives the 32-byte deployment-, origin-, profile-,
// role-, and expiry-bound redemption token from tokenSecret using RFC 5869 HKDF-SHA256.
func DeriveEnrollmentRedemptionToken(
	version uint64,
	deploymentID string,
	canonicalOrigin string,
	profileDigest string,
	invitationID []byte,
	intendedRole uint64,
	expiresAt uint64,
	tokenSecret []byte,
) ([]byte, error) {
	if version != 1 {
		return nil, errors.New("unsupported enrollment invitation version")
	}
	if !protocol.IsValidDeploymentID(deploymentID) || canonicalOrigin == "" || !protocol.IsHex64(profileDigest) {
		return nil, errors.New("invalid enrollment deployment_id, canonical_origin, or profile_digest")
	}
	if len(invitationID) != 16 || len(tokenSecret) != 32 {
		return nil, errors.New("invalid enrollment invitation_id or token_secret length")
	}
	if (intendedRole != protocol.HostRole && intendedRole != protocol.ClientRole) || expiresAt == 0 {
		return nil, errors.New("invalid enrollment role or expiry")
	}
	info := protocol.NewCanonical(protocol.EnrollmentRedemptionTokenTag)
	info.Number(version)
	info.Text(deploymentID)
	info.Text(canonicalOrigin)
	info.Text(profileDigest)
	info.Blob(invitationID)
	info.Number(intendedRole)
	info.Number(expiresAt)

	extract := hmac.New(sha256.New, invitationID)
	extract.Write(tokenSecret)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write(info)
	expand.Write([]byte{0x01})
	return expand.Sum(nil), nil
}

// ComputeEnrollmentVerifier hashes a 32-byte redemption token into a one-way verifier.
func ComputeEnrollmentVerifier(redemptionToken []byte) ([]byte, error) {
	if len(redemptionToken) != 32 {
		return nil, errors.New("invalid redemption token length")
	}
	sum := sha256.New()
	sum.Write([]byte(protocol.EnrollmentVerifierTag))
	sum.Write(redemptionToken)
	return sum.Sum(nil), nil
}

// EnrollmentRedemptionInput constructs the canonical byte sequence bound to both the
// HMAC token_proof and the enrolling device's Ed25519 signature over the WSS challenge.
func EnrollmentRedemptionInput(c protocol.Challenge, e protocol.EnrollmentRedemption, verifier []byte) []byte {
	b := protocol.NewCanonical(protocol.EnrollmentSigningTag)
	b.Number(c.Version)
	b.Text(c.Audience)
	b.Blob(c.Nonce)
	b.Number(uint64(c.ExpiresAt))
	b.Text(e.DeploymentID)
	b.Text(e.ProfileDigest)
	b.Text(e.CanonicalOrigin)
	b.Blob(e.InvitationID)
	b.Number(e.Role)
	b.Number(e.InvitationExpiresAt)
	b.Blob(e.PublicKey)
	b.Blob(verifier)
	if len(e.PQCPublicKey) > 0 {
		b.Blob(e.PQCPublicKey)
	}
	return b
}

// ComputeEnrollmentTokenProof computes HMAC-SHA256(redemptionToken, signingInput).
func ComputeEnrollmentTokenProof(redemptionToken, signingInput []byte) ([]byte, error) {
	if len(redemptionToken) != 32 {
		return nil, errors.New("invalid redemption token length")
	}
	mac := hmac.New(sha256.New, redemptionToken)
	mac.Write(signingInput)
	return mac.Sum(nil), nil
}

// ValidEnrollmentRedemptionShape checks static lengths and self-consistent device_id.
func ValidEnrollmentRedemptionShape(e protocol.EnrollmentRedemption) bool {
	if len(e.PublicKey) != ed25519.PublicKeySize || (e.Role != protocol.HostRole && e.Role != protocol.ClientRole) {
		return false
	}
	if (Device{PublicKey: e.PublicKey, Role: e.Role}).ID() != e.DeviceID {
		return false
	}
	if !protocol.IsValidDeploymentID(e.DeploymentID) || !protocol.IsHex64(e.ProfileDigest) || e.CanonicalOrigin == "" {
		return false
	}
	if len(e.InvitationID) != 16 || e.InvitationExpiresAt == 0 ||
		len(e.RedemptionToken) != 32 || len(e.TokenProof) != 32 || len(e.Signature) != ed25519.SignatureSize {
		return false
	}
	hasNoPQC := len(e.PQCPublicKey) == 0 && len(e.PQCSignature) == 0
	hasFullPQC := len(e.PQCPublicKey) == protocol.MLDSA65PublicKeySize && len(e.PQCSignature) == protocol.MLDSA65SignatureSize
	return hasNoPQC || hasFullPQC
}

// VerifyEnrollmentProofs verifies constant-time verifier match, HMAC token_proof, Ed25519 signature,
// and ML-DSA-65 signature (when PQCPublicKey is present).
func VerifyEnrollmentProofs(
	challenge protocol.Challenge,
	canonicalReq protocol.EnrollmentRedemption,
	expectedVerifier []byte,
) (errCode string) {
	candidateVerifier, err := ComputeEnrollmentVerifier(canonicalReq.RedemptionToken)
	if err != nil || subtle.ConstantTimeCompare(candidateVerifier, expectedVerifier) != 1 {
		return "invalid_enrollment_proof"
	}
	sigInput := EnrollmentRedemptionInput(challenge, canonicalReq, expectedVerifier)
	expectedProof, err := ComputeEnrollmentTokenProof(canonicalReq.RedemptionToken, sigInput)
	if err != nil || subtle.ConstantTimeCompare(expectedProof, canonicalReq.TokenProof) != 1 {
		return "invalid_enrollment_proof"
	}
	if !ed25519.Verify(canonicalReq.PublicKey, sigInput, canonicalReq.Signature) {
		return "invalid_enrollment_signature"
	}
	if len(canonicalReq.PQCPublicKey) > 0 && !protocol.VerifyMLDSA65(canonicalReq.PQCPublicKey, sigInput, canonicalReq.PQCSignature) {
		return "invalid_enrollment_signature"
	}
	return ""
}

// HostEnrollmentInviteInput constructs the canonical byte sequence signed by an admitted
// host when requesting a pairing-bound client enrollment invitation over WSS.
func HostEnrollmentInviteInput(c protocol.Challenge, req protocol.HostEnrollmentInviteRequest) []byte {
	b := protocol.NewCanonical(protocol.HostInviteSigningTag)
	b.Number(c.Version)
	b.Text(c.Audience)
	b.Blob(c.Nonce)
	b.Number(uint64(c.ExpiresAt))
	b.Text(req.DeploymentID)
	b.Text(req.ProfileDigest)
	b.Text(req.CanonicalOrigin)
	b.Blob(req.PairingInvitationID)
	b.Number(req.PairingExpiresAt)
	b.Number(req.RequestedTTLSeconds)
	b.Blob(req.PublicKey)
	if len(req.PQCPublicKey) > 0 {
		b.Blob(req.PQCPublicKey)
	}
	return b
}

// ValidHostInviteRequestShape validates static field bounds on a HostEnrollmentInviteRequest.
func ValidHostInviteRequestShape(req protocol.HostEnrollmentInviteRequest) bool {
	if len(req.PublicKey) != ed25519.PublicKeySize {
		return false
	}
	if (Device{PublicKey: req.PublicKey, Role: protocol.HostRole}).ID() != req.DeviceID {
		return false
	}
	if !protocol.IsValidDeploymentID(req.DeploymentID) || !protocol.IsHex64(req.ProfileDigest) || req.CanonicalOrigin == "" {
		return false
	}
	if len(req.PairingInvitationID) != 16 || req.PairingExpiresAt == 0 {
		return false
	}
	if req.RequestedTTLSeconds == 0 || time.Duration(req.RequestedTTLSeconds)*time.Second > protocol.MaxInvitationLifetime {
		return false
	}
	if len(req.Signature) != ed25519.SignatureSize {
		return false
	}
	hasNoPQC := len(req.PQCPublicKey) == 0 && len(req.PQCSignature) == 0
	hasFullPQC := len(req.PQCPublicKey) == protocol.MLDSA65PublicKeySize && len(req.PQCSignature) == protocol.MLDSA65SignatureSize
	return hasNoPQC || hasFullPQC
}
