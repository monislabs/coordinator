package protocol_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/monislabs/coordinator/internal/protocol"
)

func generateTestCADER(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestSwiftEnvelopeSigningVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/swift_signing_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		DeviceID        string            `json:"device_id"`
		Envelope        protocol.Envelope `json:"envelope"`
		SigningInputHex string            `json:"signing_input_hex"`
	}
	if err := protocol.DecodeStrictJSON(raw, &fixture); err != nil {
		t.Fatalf("DecodeStrictJSON failed: %v", err)
	}
	gotHex := hex.EncodeToString(fixture.Envelope.SigningInput())
	if gotHex != fixture.SigningInputHex {
		t.Fatalf("signing input mismatch:\ngot:  %s\nwant: %s", gotHex, fixture.SigningInputHex)
	}
	if err := fixture.Envelope.Verify(); err != nil {
		t.Fatalf("Verify failed on valid Swift vector: %v", err)
	}
}

func TestSwiftCryptoKitPQCHybridVectorAndTamperRejection(t *testing.T) {
	raw, err := os.ReadFile("testdata/swift_pqc_hybrid_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Envelope               protocol.Envelope `json:"envelope"`
		SigningInputHex        string            `json:"signing_input_hex"`
		MLKEM768SeedB64        string            `json:"mlkem768_seed_b64"`
		MLKEM768EncapKeyB64    string            `json:"mlkem768_encap_key_b64"`
		MLKEM768CiphertextB64  string            `json:"mlkem768_ciphertext_b64"`
		MLKEM768SharedSecretB64 string           `json:"mlkem768_shared_secret_b64"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	gotHex := hex.EncodeToString(fixture.Envelope.SigningInput())
	if gotHex != fixture.SigningInputHex {
		t.Fatalf("PQC signing input mismatch:\ngot:  %s\nwant: %s", gotHex, fixture.SigningInputHex)
	}
	if err := fixture.Envelope.Verify(); err != nil {
		t.Fatalf("Verify failed on valid Swift CryptoKit PQC hybrid vector: %v", err)
	}

	// Tampering ML-DSA-65 signature while keeping Ed25519 valid must fail.
	badPQC := fixture.Envelope
	badPQC.PQCSignature = append([]byte(nil), fixture.Envelope.PQCSignature...)
	badPQC.PQCSignature[100] ^= 0x01
	if err := badPQC.Verify(); err == nil {
		t.Fatal("expected tampered ML-DSA-65 signature to be rejected even when Ed25519 is valid")
	}

	// Tampering Ed25519 signature while keeping ML-DSA-65 valid must fail.
	badEd := fixture.Envelope
	badEd.Signature = append([]byte(nil), fixture.Envelope.Signature...)
	badEd.Signature[10] ^= 0x01
	if err := badEd.Verify(); err == nil {
		t.Fatal("expected tampered Ed25519 signature to be rejected even when ML-DSA-65 is valid")
	}

	// Stripping ML-DSA-65 signature while keeping SenderPQCPublicKey must fail.
	stripped := fixture.Envelope
	stripped.PQCSignature = nil
	if err := stripped.Verify(); err == nil {
		t.Fatal("expected stripped ML-DSA-65 signature to be rejected")
	}

	// Verify Go stdlib crypto/mlkem interop with Swift CryptoKit MLKEM768 vector.
	kemSeed, err := base64.StdEncoding.DecodeString(fixture.MLKEM768SeedB64)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantEncap, _ := base64.StdEncoding.DecodeString(fixture.MLKEM768EncapKeyB64)
	if !bytes.Equal(dk.EncapsulationKey().Bytes(), wantEncap) {
		t.Fatal("ML-KEM-768 encapsulation key mismatch between Go stdlib and Swift CryptoKit")
	}
	ct, _ := base64.StdEncoding.DecodeString(fixture.MLKEM768CiphertextB64)
	wantSS, _ := base64.StdEncoding.DecodeString(fixture.MLKEM768SharedSecretB64)
	gotSS, err := dk.Decapsulate(ct)
	if err != nil || !bytes.Equal(gotSS, wantSS) {
		t.Fatalf("ML-KEM-768 decapsulated shared secret mismatch: err=%v", err)
	}
}

func TestPublicServiceProfileDigestAndJSON(t *testing.T) {
	caB64 := generateTestCADER(t, true)
	base := protocol.PublicServiceProfile{
		AllowedRelayHosts: nil, // must normalize to [] in JSON, never null
		Audience:          "monis-selfhost",
		CoordinatorURL:    "wss://203.0.114.10:8443/v1/ws",
		DeploymentID:      "monis-selfhost",
		DisplayName:       "Monis Self-Hosted",
		Kind:              protocol.DeploymentKindSelfHosted,
		Version:           1,
	}
	norm, err := base.Normalized()
	if err != nil {
		t.Fatalf("Normalized failed: %v", err)
	}
	encoded, err := json.Marshal(norm)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"allowed_relay_hosts":[]`) {
		t.Fatalf("expected empty JSON array for allowed_relay_hosts, got %s", encoded)
	}
	if strings.Contains(string(encoded), `"pinned_ca_der"`) {
		t.Fatalf("expected pinned_ca_der to be omitted when empty, got %s", encoded)
	}

	d1, err := norm.ProfileDigest()
	if err != nil {
		t.Fatalf("ProfileDigest without pinned CA failed: %v", err)
	}
	normWithCA := norm
	normWithCA.PinnedCADER = caB64
	d2, err := normWithCA.ProfileDigest()
	if err != nil {
		t.Fatalf("ProfileDigest with pinned CA failed: %v", err)
	}
	if d1 == d2 {
		t.Fatal("ProfileDigest must change when pinned_ca_der is added")
	}

	// Non-CA certificate in pinned_ca_der must be rejected.
	leafB64 := generateTestCADER(t, false)
	badCA := norm
	badCA.PinnedCADER = leafB64
	if _, err := badCA.ProfileDigest(); err == nil {
		t.Fatal("expected non-CA certificate in pinned_ca_der to be rejected")
	}
}

func TestServerInvitationBundlesSingleLine(t *testing.T) {
	caB64 := generateTestCADER(t, true)
	prof, err := (protocol.PublicServiceProfile{
		AllowedRelayHosts: []string{},
		Audience:          "monis-selfhost",
		CoordinatorURL:    "wss://coord.example.com:8443/v1/ws",
		DeploymentID:      "monis-selfhost",
		DisplayName:       "Monis Self-Hosted",
		Kind:              protocol.DeploymentKindSelfHosted,
		PinnedCADER:       caB64,
		Version:           1,
	}).Normalized()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := prof.ProfileDigest()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		role uint32
		kind string
	}{
		{uint32(protocol.HostRole), protocol.KindMacServerInvitation},
		{uint32(protocol.ClientRole), protocol.KindClientServerInvitation},
	} {
		wire := protocol.ServiceEnrollmentInvitationWire{
			DeploymentID:  prof.DeploymentID,
			ExpiresAt:     uint64(time.Now().Add(protocol.DefaultInvitationTTL).Unix()),
			IntendedRole:  tc.role,
			InvitationID:  bytes.Repeat([]byte{0x11}, 16),
			ProfileDigest: digest,
			TokenSecret:   bytes.Repeat([]byte{0x22}, 32),
			Version:       1,
		}
		bundle, err := protocol.NewServerInvitationBundle(prof, wire)
		if err != nil {
			t.Fatalf("NewServerInvitationBundle(%d) failed: %v", tc.role, err)
		}
		if bundle.Kind != tc.kind {
			t.Fatalf("got kind %q, want %q", bundle.Kind, tc.kind)
		}
		line, err := bundle.MarshalSingleLine()
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("expected single-line JSON without newlines, got %q", line)
		}
		var roundTrip protocol.ServerInvitationBundle
		if err := protocol.DecodeStrictJSON([]byte(line), &roundTrip); err != nil {
			t.Fatalf("strict decode of bundle failed: %v", err)
		}
	}
}

func TestEndpointValidationPolicy(t *testing.T) {
	validHosts := []string{
		"203.0.114.10",
		"192.168.1.50",
		"100.64.10.5",
		"coord.example.com",
		"[2606:4700:4700::1111]",
	}
	for _, h := range validHosts {
		if _, err := protocol.ValidateSelfHostHostOrAddress(h); err != nil {
			t.Errorf("expected host %q to be valid, got error: %v", h, err)
		}
	}

	invalidHosts := []string{
		"",
		"localhost",
		"sub.localhost",
		"127.0.0.1",
		"0.0.0.0",
		"169.254.169.254",
		"100.100.100.200",
		"203.0.113.10", // TEST-NET-3
		"192.0.2.1",    // TEST-NET-1
		"198.51.100.1", // TEST-NET-2
		"198.18.0.1",   // Benchmarking
		"[::1]",
		"[fe80::1]",
		"[2001:db8::1]",
		"singlelabel",
		"010.1.1.1",
	}
	for _, h := range invalidHosts {
		if _, err := protocol.ValidateSelfHostHostOrAddress(h); err == nil {
			t.Errorf("expected host %q to be rejected", h)
		}
	}
}
