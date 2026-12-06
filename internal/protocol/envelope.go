package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// MLDSA65PublicKeySize is the NIST FIPS 204 ML-DSA-65 public key byte length (1,952 bytes).
	MLDSA65PublicKeySize = mldsa65.PublicKeySize
	// MLDSA65SignatureSize is the NIST FIPS 204 ML-DSA-65 signature byte length (3,309 bytes).
	MLDSA65SignatureSize = mldsa65.SignatureSize
	// MLKEM768EncapsulationKeySize is the NIST FIPS 203 ML-KEM-768 encapsulation key byte length (1,184 bytes).
	MLKEM768EncapsulationKeySize = 1184
	// MLKEM768CiphertextSize is the NIST FIPS 203 ML-KEM-768 ciphertext byte length (1,088 bytes).
	MLKEM768CiphertextSize = 1088
)

// ValidMLDSA65PublicKey reports whether pubBytes decodes as a valid 1,952-byte ML-DSA-65 public key.
func ValidMLDSA65PublicKey(pubBytes []byte) bool {
	if len(pubBytes) != MLDSA65PublicKeySize {
		return false
	}
	var pub mldsa65.PublicKey
	return pub.UnmarshalBinary(pubBytes) == nil
}

// VerifyMLDSA65 verifies a 3,309-byte pure ML-DSA-65 signature (empty context) over msg.
func VerifyMLDSA65(pubBytes, msg, sig []byte) bool {
	if len(pubBytes) != MLDSA65PublicKeySize || len(sig) != MLDSA65SignatureSize {
		return false
	}
	var pub mldsa65.PublicKey
	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		return false
	}
	return mldsa65.Verify(&pub, msg, nil, sig)
}

// Envelope maps DCWire_Envelope onto JSON with identical Ed25519-signed canonical fields.
// Both Mode 1 (first-time pairing invitation with 6-digit human approval, kinds 1..8) and
// Mode 2 (paired reconnection, kinds 1..5) are end-to-end authenticated by the peers'
// pairing secret or paired PSK; the coordinator never holds either secret.
type Envelope struct {
	Version            uint64 `json:"version"`
	Kind               uint64 `json:"kind"`
	Role               uint64 `json:"role"`
	Mode               uint64 `json:"mode"`
	SenderPublicKey    []byte `json:"sender_public_key"`
	HostPublicKey      []byte `json:"host_public_key"`
	ClientPublicKey    []byte `json:"client_public_key"`
	CredentialID       []byte `json:"credential_id"`
	ClientNonce        []byte `json:"client_nonce"`
	HostNonce          []byte `json:"host_nonce"`
	SessionID          []byte `json:"session_id"`
	EphemeralPublicKey []byte `json:"ephemeral_public_key"`
	DeviceName         string `json:"device_name"`
	Sequence           uint64 `json:"sequence"`
	ICEGeneration      uint64 `json:"ice_generation"`
	SignalType         uint64 `json:"signal_type"`
	SDP                string `json:"sdp"`
	Candidate          string `json:"candidate"`
	SDPMid             string `json:"sdp_mid"`
	SDPMLineIndex      int32  `json:"sdp_mline_index"`
	HasSDPMid          bool   `json:"has_sdp_mid"`
	AuthenticationCode []byte `json:"authentication_code"`
	Signature          []byte `json:"signature"`
	ApprovalNonce      []byte `json:"approval_nonce"`
	SenderPQCPublicKey []byte `json:"sender_pqc_public_key,omitempty"`
	PQKEMPayload       []byte `json:"pq_kem_payload,omitempty"`
	PQCSignature       []byte `json:"pqc_signature,omitempty"`
}

// SigningInput returns the canonical U64BE-framed byte sequence signed by SenderPublicKey.
// SDP text includes the DTLS fingerprint; SDP bytes are never normalized prior to verification.
func (e Envelope) SigningInput() []byte {
	b := NewCanonical(DeviceEnvelopeSignatureTag)
	b.Number(e.Version)
	b.Number(e.Kind)
	b.Number(e.Role)
	b.Number(e.Mode)
	b.Blob(e.SenderPublicKey)
	b.Blob(e.HostPublicKey)
	b.Blob(e.ClientPublicKey)
	b.Blob(e.CredentialID)
	b.Blob(e.ClientNonce)
	b.Blob(e.HostNonce)
	b.Blob(e.SessionID)
	b.Blob(e.EphemeralPublicKey)
	b.Text(e.DeviceName)
	b.Number(e.Sequence)
	b.Number(e.ICEGeneration)
	b.Number(e.SignalType)
	b.Text(e.SDP)
	b.Text(e.Candidate)
	b.Text(e.SDPMid)
	b.Number(uint64(int64(e.SDPMLineIndex)))
	if e.HasSDPMid {
		b.Number(1)
	} else {
		b.Number(0)
	}
	b.Blob(e.ApprovalNonce)
	if len(e.SenderPQCPublicKey) > 0 || len(e.PQKEMPayload) > 0 {
		b.Blob(e.SenderPQCPublicKey)
		b.Blob(e.PQKEMPayload)
	}
	b.Blob(e.AuthenticationCode)
	return b
}

// PairedCredentialID computes the deterministic 32-byte credential identifier for a paired (host, client) tuple.
func PairedCredentialID(host, client []byte) []byte {
	b := append([]byte(PairedCredentialIDTag), host...)
	b = append(b, client...)
	digest := sha256.Sum256(b)
	return digest[:]
}

// Verify validates a Mode 2 (already paired) envelope.
func (e Envelope) Verify() error {
	return e.VerifyForServer(false)
}

// VerifyForServer validates envelope structure, role invariants, SDP/ICE bounds, and Ed25519 signature.
// When allowInvitationMode is true, Mode 1 pairing envelopes (kinds 1..8) are also permitted.
func (e Envelope) VerifyForServer(allowInvitationMode bool) error {
	maxKind := uint64(5)
	if allowInvitationMode && e.Mode == 1 {
		maxKind = 8
	}
	if e.Version != 1 || e.Kind < 1 || e.Kind > maxKind || (e.Role != HostRole && e.Role != ClientRole) ||
		len(e.SenderPublicKey) != 32 || len(e.HostPublicKey) != 32 || len(e.ClientPublicKey) != 32 ||
		len(e.ClientNonce) != 32 || len(e.AuthenticationCode) != 32 || len(e.Signature) != 64 {
		return errors.New("invalid envelope")
	}
	hasNoPQC := len(e.SenderPQCPublicKey) == 0 && len(e.PQCSignature) == 0
	hasFullPQC := len(e.SenderPQCPublicKey) == MLDSA65PublicKeySize && len(e.PQCSignature) == MLDSA65SignatureSize
	if !hasNoPQC && !hasFullPQC {
		return errors.New("invalid pqc envelope fields")
	}
	switch e.Kind {
	case 1, 3:
		if len(e.PQKEMPayload) != 0 && len(e.PQKEMPayload) != MLKEM768EncapsulationKeySize {
			return errors.New("invalid pq kem encapsulation key")
		}
		if hasFullPQC && len(e.PQKEMPayload) != MLKEM768EncapsulationKeySize {
			return errors.New("missing pq kem encapsulation key")
		}
	case 2:
		if len(e.PQKEMPayload) != 0 && len(e.PQKEMPayload) != MLKEM768CiphertextSize {
			return errors.New("invalid pq kem ciphertext")
		}
		if len(e.SenderPQCPublicKey) == 0 && len(e.PQKEMPayload) != 0 {
			return errors.New("unexpected pq kem ciphertext without pqc identity")
		}
	default:
		if len(e.PQKEMPayload) != 0 {
			return errors.New("unexpected pq kem payload")
		}
	}
	switch e.Mode {
	case 2:
		if len(e.ApprovalNonce) != 0 || !bytes.Equal(e.CredentialID, PairedCredentialID(e.HostPublicKey, e.ClientPublicKey)) {
			return errors.New("invalid envelope")
		}
	case 1:
		if !allowInvitationMode || len(e.CredentialID) != 16 {
			return errors.New("invalid envelope")
		}
		if e.Kind == 6 || e.Kind == 7 {
			if len(e.ApprovalNonce) != 32 {
				return errors.New("invalid approval nonce")
			}
		} else if len(e.ApprovalNonce) != 0 {
			return errors.New("unexpected approval nonce")
		}
	default:
		return errors.New("invalid envelope")
	}
	expected := e.HostPublicKey
	if e.Role == ClientRole {
		expected = e.ClientPublicKey
	}
	if !bytes.Equal(expected, e.SenderPublicKey) {
		return errors.New("sender role mismatch")
	}
	if e.Kind == 1 {
		if e.Role != ClientRole || len(e.HostNonce) != 0 || len(e.SessionID) != 0 {
			return errors.New("invalid client hello")
		}
	} else if len(e.HostNonce) != 32 || len(e.SessionID) != 32 {
		return errors.New("missing session binding")
	}
	if e.Kind == 6 || e.Kind == 7 {
		expectedRole := HostRole
		if e.Kind == 7 {
			expectedRole = ClientRole
		}
		if e.Mode != 1 || e.Role != expectedRole || len(e.EphemeralPublicKey) != 0 || e.DeviceName != "" ||
			e.Sequence != 0 || e.ICEGeneration != 0 || !e.emptySignal() {
			return errors.New("invalid approval envelope")
		}
	} else if e.Kind == 8 {
		if e.Mode != 1 || e.Role != HostRole || e.SignalType < 1 || e.SignalType > 4 ||
			len(e.EphemeralPublicKey) != 0 || e.DeviceName != "" ||
			e.Sequence != 0 || e.ICEGeneration != 0 ||
			e.SDP != "" || e.Candidate != "" || e.SDPMid != "" || e.SDPMLineIndex != 0 || e.HasSDPMid {
			return errors.New("invalid pairing failure envelope")
		}
	} else if e.Kind <= 3 {
		if len(e.EphemeralPublicKey) != 32 || len(e.DeviceName) == 0 || len(e.DeviceName) > 80 || !utf8.ValidString(e.DeviceName) ||
			e.Sequence != 0 || e.ICEGeneration != 0 || !e.emptySignal() ||
			(e.Kind == 2 && e.Role != HostRole) || (e.Kind == 3 && e.Role != ClientRole) {
			return errors.New("invalid handshake fields")
		}
	} else {
		if len(e.EphemeralPublicKey) != 0 || e.DeviceName != "" {
			return errors.New("unexpected handshake fields")
		}
		if e.Kind == 4 {
			if e.Role != HostRole || e.Sequence != 0 || e.ICEGeneration != 0 || !e.emptySignal() {
				return errors.New("invalid host acceptance")
			}
		} else if e.Sequence == 0 || !e.validSignal() {
			return errors.New("invalid signal")
		}
	}
	sigInput := e.SigningInput()
	if !ed25519.Verify(e.SenderPublicKey, sigInput, e.Signature) {
		return errors.New("invalid signature")
	}
	if hasFullPQC && !VerifyMLDSA65(e.SenderPQCPublicKey, sigInput, e.PQCSignature) {
		return errors.New("invalid pqc signature")
	}
	return nil
}

func (e Envelope) emptySignal() bool {
	return e.SignalType == 0 && e.SDP == "" && e.Candidate == "" && e.SDPMid == "" && e.SDPMLineIndex == 0 && !e.HasSDPMid
}

func (e Envelope) validSignal() bool {
	if e.SignalType == 4 {
		return e.ICEGeneration == 0 && e.SDP == "" && e.Candidate == "" && e.SDPMid == "" && e.SDPMLineIndex == 0 && !e.HasSDPMid
	}
	if e.ICEGeneration == 0 {
		return false
	}
	switch e.SignalType {
	case 1, 2:
		return validSDP(e.SDP) && e.Candidate == "" && e.SDPMid == "" && e.SDPMLineIndex == 0 && !e.HasSDPMid && e.Role == e.SignalType
	case 3:
		return e.SDP == "" && strings.HasPrefix(e.Candidate, "candidate:") && len(e.Candidate) <= 4096 &&
			!strings.ContainsRune(e.Candidate, 0) && utf8.ValidString(e.Candidate) && len(e.SDPMid) <= 128 && utf8.ValidString(e.SDPMid) &&
			(e.HasSDPMid || e.SDPMid == "") && e.SDPMLineIndex >= 0 && e.SDPMLineIndex <= 65535
	case 5:
		return e.Role == HostRole && e.Candidate == "" && e.SDPMid == "" && e.SDPMLineIndex == 0 && !e.HasSDPMid &&
			len(e.SDP) <= 360 && !strings.ContainsRune(e.SDP, 0) && utf8.ValidString(e.SDP)
	case 6:
		return e.Role == ClientRole && e.Candidate == "" && e.SDPMid == "" && e.SDPMLineIndex == 0 && !e.HasSDPMid &&
			(e.SDP == "takeover" || e.SDP == "normal")
	}
	return false
}

func validSDP(sdp string) bool {
	if len(sdp) > 64*1024 || !strings.HasPrefix(sdp, "v=0") || strings.ContainsRune(sdp, 0) || !utf8.ValidString(sdp) {
		return false
	}
	found := false
	for _, line := range strings.FieldsFunc(sdp, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if !strings.HasPrefix(line, "a=fingerprint:") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "a=fingerprint:sha-256" {
			return false
		}
		octets := strings.Split(parts[1], ":")
		if len(octets) != 32 {
			return false
		}
		for _, octet := range octets {
			if len(octet) != 2 {
				return false
			}
			if _, err := hex.DecodeString(octet); err != nil {
				return false
			}
		}
		found = true
	}
	return found
}
