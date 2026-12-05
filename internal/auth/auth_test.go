package auth_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/monislabs/coordinator/internal/auth"
	"github.com/monislabs/coordinator/internal/protocol"
)

func TestRegistrationAndEnrollmentProofs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dev := auth.Device{PublicKey: pub, Role: protocol.HostRole}
	parsedPub, err := auth.ParsePublicKey(base64.StdEncoding.EncodeToString(pub))
	if err != nil || !bytes.Equal(parsedPub, pub) {
		t.Fatalf("ParsePublicKey round-trip failed: %v", err)
	}

	now := time.Unix(1900000000, 0)
	ch := protocol.Challenge{
		Version:   1,
		Audience:  "monis-selfhost",
		Nonce:     bytes.Repeat([]byte{0x42}, 32),
		ExpiresAt: now.Add(30 * time.Second).Unix(),
	}
	sig := ed25519.Sign(priv, auth.RegistrationInput(ch, dev))
	if !auth.VerifyRegistration(ch, dev, sig, now) {
		t.Fatal("VerifyRegistration failed on valid signature")
	}
	if auth.VerifyRegistration(ch, dev, sig, now.Add(31*time.Second)) {
		t.Fatal("VerifyRegistration accepted expired challenge")
	}

	invID := bytes.Repeat([]byte{0xaa}, 16)
	secret := bytes.Repeat([]byte{0xbb}, 32)
	digest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	origin := "wss://203.0.114.10:8443"
	exp := uint64(now.Add(590 * time.Second).Unix())

	redemptionToken, err := auth.DeriveEnrollmentRedemptionToken(
		1, "monis-selfhost", origin, digest, invID, protocol.HostRole, exp, secret,
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := auth.ComputeEnrollmentVerifier(redemptionToken)
	if err != nil {
		t.Fatal(err)
	}

	req := protocol.EnrollmentRedemption{
		DeviceID:            dev.ID(),
		PublicKey:           pub,
		Role:                protocol.HostRole,
		DeploymentID:        "monis-selfhost",
		ProfileDigest:       digest,
		CanonicalOrigin:     origin,
		InvitationID:        invID,
		InvitationExpiresAt: exp,
		RedemptionToken:     redemptionToken,
	}
	sigInput := auth.EnrollmentRedemptionInput(ch, req, verifier)
	proof, err := auth.ComputeEnrollmentTokenProof(redemptionToken, sigInput)
	if err != nil {
		t.Fatal(err)
	}
	req.TokenProof = proof
	req.Signature = ed25519.Sign(priv, sigInput)

	if !auth.ValidEnrollmentRedemptionShape(req) {
		t.Fatal("expected valid enrollment shape")
	}
	if code := auth.VerifyEnrollmentProofs(ch, req, verifier); code != "" {
		t.Fatalf("VerifyEnrollmentProofs failed: %s", code)
	}

	tampered := req
	tampered.TokenProof = append([]byte(nil), req.TokenProof...)
	tampered.TokenProof[0] ^= 0xff
	if code := auth.VerifyEnrollmentProofs(ch, tampered, verifier); code != "invalid_enrollment_proof" {
		t.Fatalf("expected invalid_enrollment_proof, got %q", code)
	}
}
