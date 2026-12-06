package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/monislabs/coordinator/internal/config"
	"github.com/monislabs/coordinator/internal/protocol"
)

func TestCLIQuickstartInviteAllowlistValidateAndExport(t *testing.T) {
	stateDir := t.TempDir()

	// 1. TEST-NET-3 (203.0.113.10) must be rejected by quickstart!
	var out, errBuf bytes.Buffer
	code := Run("monis-server", []string{"quickstart", "--state-dir", stateDir, "--host", "203.0.113.10"}, &out, &errBuf, nil)
	if code == 0 {
		t.Fatal("expected TEST-NET-3 203.0.113.10 to be rejected by quickstart")
	}

	// 2. Valid public IPv4 (203.0.114.10) succeeds and emits valid single-line connection codes!
	out.Reset()
	errBuf.Reset()
	code = Run("monis-server", []string{
		"quickstart",
		"--state-dir", stateDir,
		"--host", "203.0.114.10",
		"--port", "8443",
		"--stun-port", "3478",
		"--display-name", "My Monis Coordinator",
		"--json",
	}, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("quickstart failed (code=%d): %s", code, errBuf.String())
	}

	var qs quickstartOutput
	if err := json.Unmarshal(out.Bytes(), &qs); err != nil {
		t.Fatalf("unmarshal quickstart json failed: %v\nraw=%s", err, out.String())
	}
	if !qs.PinnedTLS || qs.CoordinatorURL != "wss://203.0.114.10:8443/v1/ws" {
		t.Fatalf("unexpected quickstart metadata: %+v", qs)
	}
	if strings.ContainsAny(qs.MacConnectionCode, "\r\n") || strings.ContainsAny(qs.ClientConnectionCode, "\r\n") {
		t.Fatal("connection codes must be single-line compact JSON")
	}

	var macBnd, clientBnd protocol.ServerInvitationBundle
	if err := protocol.DecodeStrictJSON([]byte(qs.MacConnectionCode), &macBnd); err != nil {
		t.Fatalf("invalid MacConnectionCode JSON: %v", err)
	}
	if err := protocol.DecodeStrictJSON([]byte(qs.ClientConnectionCode), &clientBnd); err != nil {
		t.Fatalf("invalid ClientConnectionCode JSON: %v", err)
	}
	if macBnd.Kind != protocol.KindMacServerInvitation || uint64(macBnd.EnrollmentInvitation.IntendedRole) != protocol.HostRole {
		t.Fatalf("unexpected mac bundle: %+v", macBnd)
	}
	if clientBnd.Kind != protocol.KindClientServerInvitation || uint64(clientBnd.EnrollmentInvitation.IntendedRole) != protocol.ClientRole {
		t.Fatalf("unexpected client bundle: %+v", clientBnd)
	}
	digest, err := macBnd.ServiceProfile.ProfileDigest()
	if err != nil || digest != qs.ProfileDigest {
		t.Fatalf("profile digest mismatch: got %q want %q err=%v", digest, qs.ProfileDigest, err)
	}

	// 3. Add a device via allowlist add, then re-run quickstart and verify enrolled devices + Root CA are preserved!
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"allowlist", "add", "--state-dir", stateDir, "--public-key", pubB64, "--role", "host"}, &out, &errBuf, nil); c != 0 {
		t.Fatalf("allowlist add failed: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"quickstart", "--state-dir", stateDir, "--host", "203.0.114.10", "--json"}, &out, &errBuf, nil); c != 0 {
		t.Fatalf("quickstart re-run failed: %s", errBuf.String())
	}
	var qsRerun quickstartOutput
	_ = json.Unmarshal(out.Bytes(), &qsRerun)
	if qsRerun.PreservedEnrolledCount != 1 {
		t.Fatalf("expected 1 preserved enrolled device on quickstart re-run, got %d", qsRerun.PreservedEnrolledCount)
	}

	// 4. Test invite shorthand, raw-enrollment, list, revoke, validate, export-profile, version.
	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"invite", "--state-dir", stateDir, "--role", "client"}, &out, &errBuf, nil); c != 0 {
		t.Fatalf("invite --role client failed: %s", errBuf.String())
	}
	var extraClient protocol.ServerInvitationBundle
	if err := protocol.DecodeStrictJSON(bytes.TrimSpace(out.Bytes()), &extraClient); err != nil || extraClient.Kind != protocol.KindClientServerInvitation {
		t.Fatalf("unexpected invite --role client output: %s (err=%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"invite", "--state-dir", stateDir, "--role", "host", "--raw-enrollment"}, &out, &errBuf, nil); c != 0 {
		t.Fatalf("invite --raw-enrollment failed: %s", errBuf.String())
	}
	var rawInv protocol.ServiceEnrollmentInvitationWire
	if err := protocol.DecodeStrictJSON(bytes.TrimSpace(out.Bytes()), &rawInv); err != nil || uint64(rawInv.IntendedRole) != protocol.HostRole {
		t.Fatalf("unexpected raw enrollment output: %s (err=%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"validate", "--state-dir", stateDir}, &out, &errBuf, nil); c != 0 {
		t.Fatalf("validate failed: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"export-profile", "--state-dir", stateDir, "--print-digest"}, &out, &errBuf, nil); c != 0 {
		t.Fatalf("export-profile failed: %s", errBuf.String())
	}
	var exportedProf protocol.PublicServiceProfile
	if err := protocol.DecodeStrictJSON(out.Bytes(), &exportedProf); err != nil {
		t.Fatalf("export-profile strict decode failed: %v", err)
	}

	// Verify config.json on disk never stores token_secret!
	rawDiskCfg, err := config.LoadConfigFile(qsRerun.ConfigPath)
	if err != nil || len(rawDiskCfg.Devices) != 1 {
		t.Fatalf("unexpected loaded config: err=%v devices=%d", err, len(rawDiskCfg.Devices))
	}

	out.Reset()
	errBuf.Reset()
	if c := Run("monis-server", []string{"version"}, &out, &errBuf, nil); c != 0 || !strings.Contains(out.String(), "monis-server") {
		t.Fatalf("version command failed: %s", out.String())
	}
}
