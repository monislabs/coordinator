package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/monislabs/coordinator/internal/auth"
	"github.com/monislabs/coordinator/internal/config"
	"github.com/monislabs/coordinator/internal/protocol"
	"github.com/monislabs/coordinator/internal/server"
)

type testDevice struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	dev  auth.Device
}

func newTestDevice(t *testing.T, role uint64) testDevice {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testDevice{
		pub:  pub,
		priv: priv,
		dev:  auth.Device{PublicKey: pub, Role: role},
	}
}

func signEnvelope(e protocol.Envelope, signer testDevice) protocol.Envelope {
	e.Signature = ed25519.Sign(signer.priv, e.SigningInput())
	return e
}

func readEvent(t *testing.T, ctx context.Context, ws *websocket.Conn) protocol.Event {
	t.Helper()
	_, raw, err := ws.Read(ctx)
	if err != nil {
		t.Fatalf("ws.Read failed: %v", err)
	}
	var ev protocol.Event
	if err := protocol.DecodeStrictJSON(raw, &ev); err != nil {
		t.Fatalf("DecodeStrictJSON(Event) failed: %v (raw=%s)", err, raw)
	}
	return ev
}

func writeCmd(t *testing.T, ctx context.Context, ws *websocket.Conn, cmd protocol.Command) {
	t.Helper()
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("ws.Write failed: %v", err)
	}
}

func TestEndToEndPinnedTLSWSSOnboardingRendezvousPairingAndRevocation(t *testing.T) {
	stateDir := t.TempDir()
	cfgPath := filepath.Join(stateDir, "config.json")
	now := time.Now().UTC().Truncate(time.Second)

	// Bind a real TCP port on a public-style test listener? On loopback we bind 127.0.0.1:0
	// while using a DNS name "coord.example.com" with a custom DialContext routing to 127.0.0.1:<port>
	// so the client exercises real TLS 1.3 SNI + custom Root CA anchor verification!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	pki, pinnedB64, _, err := config.EnsureSelfSignedPKI(stateDir, "coord.example.com", now)
	if err != nil {
		t.Fatal(err)
	}

	coordURL := fmt.Sprintf("wss://coord.example.com:%d/v1/ws", port)
	origin := fmt.Sprintf("wss://coord.example.com:%d", port)
	cfg := config.DefaultConfig()
	cfg.Deployment = &config.DeploymentConfig{
		DeploymentID:      "monis-selfhost",
		Kind:              protocol.DeploymentKindSelfHosted,
		DisplayName:       "Monis Self-Hosted",
		CoordinatorURL:    coordURL,
		AllowedRelayHosts: []string{},
		PinnedCADER:       pinnedB64,
	}

	macBundle, _, err := cfg.IssueBundleInvitation(protocol.HostRole, protocol.DefaultInvitationTTL, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.WriteConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	srv, err := server.New(cfg, server.Options{
		ConfigPath:   cfgPath,
		PingInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	go srv.Run(runCtx)

	httpSrv := &http.Server{
		Handler:   srv,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go func() {
		_ = httpSrv.ServeTLS(ln, pki.CertPEM, pki.KeyPEM)
	}()
	defer httpSrv.Close()

	// Build an HTTP/WSS client that trusts ONLY macBundle.ServiceProfile.PinnedCADER!
	caDER, err := base64.StdEncoding.DecodeString(macBundle.ServiceProfile.PinnedCADER)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(caCert)

	pinnedTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    rootPool,
			ServerName: "coord.example.com",
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, ln.Addr().String())
		},
	}
	httpClient := &http.Client{Transport: pinnedTransport, Timeout: 5 * time.Second}

	// 1. Verify GET /healthz returns 200 OK JSON {"status":"ok"} over pinned TLS 1.3.
	healthResp, err := httpClient.Get(fmt.Sprintf("https://coord.example.com:%d/healthz", port))
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	healthBody, _ := io.ReadAll(healthResp.Body)
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK || string(bytes.TrimSpace(healthBody)) != `{"status":"ok"}` {
		t.Fatalf("unexpected /healthz status=%d body=%s", healthResp.StatusCode, healthBody)
	}

	dialWS := func(ctx context.Context) *websocket.Conn {
		ws, _, dialErr := websocket.Dial(ctx, coordURL, &websocket.DialOptions{
			HTTPClient:   httpClient,
			Subprotocols: []string{protocol.WebSocketSubprotocol},
		})
		if dialErr != nil {
			t.Fatalf("websocket.Dial failed: %v", dialErr)
		}
		ws.SetReadLimit(protocol.MaxMessageBytes)
		return ws
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 2. Unenrolled stranger is rejected on register.
	stranger := newTestDevice(t, protocol.HostRole)
	strangerWS := dialWS(ctx)
	chEv := readEvent(t, ctx, strangerWS)
	writeCmd(t, ctx, strangerWS, protocol.Command{
		Type: "register",
		Registration: &protocol.Registration{
			DeviceID:  stranger.dev.ID(),
			Signature: ed25519.Sign(stranger.priv, auth.RegistrationInput(*chEv.Challenge, stranger.dev)),
		},
	})
	if _, _, err := strangerWS.Read(ctx); err == nil {
		t.Fatal("expected un-allowlisted device registration to be closed")
	}
	_ = strangerWS.CloseNow()

	// 3. Mac enrolls using macBundle!
	macHost := newTestDevice(t, protocol.HostRole)
	redeem := func(dev testDevice, inv protocol.ServiceEnrollmentInvitationWire) protocol.Event {
		ws := dialWS(ctx)
		defer ws.CloseNow()
		ch := *readEvent(t, ctx, ws).Challenge
		rt, err := auth.DeriveEnrollmentRedemptionToken(
			inv.Version, inv.DeploymentID, origin, inv.ProfileDigest,
			inv.InvitationID, uint64(inv.IntendedRole), inv.ExpiresAt, inv.TokenSecret,
		)
		if err != nil {
			t.Fatal(err)
		}
		ver, err := auth.ComputeEnrollmentVerifier(rt)
		if err != nil {
			t.Fatal(err)
		}
		req := protocol.EnrollmentRedemption{
			DeviceID:            dev.dev.ID(),
			PublicKey:           dev.pub,
			Role:                dev.dev.Role,
			DeploymentID:        inv.DeploymentID,
			ProfileDigest:       inv.ProfileDigest,
			CanonicalOrigin:     origin,
			InvitationID:        inv.InvitationID,
			InvitationExpiresAt: inv.ExpiresAt,
			RedemptionToken:     rt,
		}
		sigIn := auth.EnrollmentRedemptionInput(ch, req, ver)
		req.TokenProof, _ = auth.ComputeEnrollmentTokenProof(rt, sigIn)
		req.Signature = ed25519.Sign(dev.priv, sigIn)
		writeCmd(t, ctx, ws, protocol.Command{Type: "enroll", Enrollment: &req})
		return readEvent(t, ctx, ws)
	}

	enrolledMac := redeem(macHost, macBundle.EnrollmentInvitation)
	if enrolledMac.Type != "enrolled" || enrolledMac.DeviceID != macHost.dev.ID() {
		t.Fatalf("Mac enrollment failed: %+v", enrolledMac)
	}
	// Replay of consumed Mac invitation by a second host must fail with invitation_already_consumed.
	secondHost := newTestDevice(t, protocol.HostRole)
	replayEv := redeem(secondHost, macBundle.EnrollmentInvitation)
	if replayEv.Type != "error" || replayEv.Code != "invitation_already_consumed" {
		t.Fatalf("expected invitation_already_consumed on replay, got %+v", replayEv)
	}

	// 4. Mac registers, publishes Nebula rendezvous, and issues pairing-bound client invitation in-band!
	registerWS := func(dev testDevice, oneShot bool) (*websocket.Conn, protocol.Challenge) {
		ws := dialWS(ctx)
		ch := *readEvent(t, ctx, ws).Challenge
		writeCmd(t, ctx, ws, protocol.Command{
			Type: "register",
			Registration: &protocol.Registration{
				DeviceID:  dev.dev.ID(),
				OneShot:   oneShot,
				Signature: ed25519.Sign(dev.priv, auth.RegistrationInput(ch, dev.dev)),
			},
		})
		ev := readEvent(t, ctx, ws)
		if ev.Type != "registered" || ev.DeviceID != dev.dev.ID() {
			t.Fatalf("register failed: %+v", ev)
		}
		return ws, ch
	}

	macWS, macCh := registerWS(macHost, false)
	defer macWS.CloseNow()

	rid := "0123456789abcdef0123456789abcdef"
	sealedBlob := bytes.Repeat([]byte{0x7e}, 96)
	writeCmd(t, ctx, macWS, protocol.Command{
		Type: "publish_rendezvous",
		Rendezvous: &protocol.RendezvousPublish{
			RendezvousID:  rid,
			SealedPayload: sealedBlob,
			TTLSeconds:    180,
		},
	})
	pubEv := readEvent(t, ctx, macWS)
	if pubEv.Type != "rendezvous_published" || pubEv.RendezvousID != rid {
		t.Fatalf("publish_rendezvous failed: %+v", pubEv)
	}

	pairingInvID := bytes.Repeat([]byte{0x33}, 16)
	pairingExp := uint64(time.Now().Add(5 * time.Minute).Unix())
	hostInvReq := protocol.HostEnrollmentInviteRequest{
		DeviceID:            macHost.dev.ID(),
		PublicKey:           macHost.pub,
		DeploymentID:        "monis-selfhost",
		ProfileDigest:       macBundle.EnrollmentInvitation.ProfileDigest,
		CanonicalOrigin:     origin,
		PairingInvitationID: pairingInvID,
		PairingExpiresAt:    pairingExp,
		RequestedTTLSeconds: 300,
	}
	hostInvReq.Signature = ed25519.Sign(macHost.priv, auth.HostEnrollmentInviteInput(macCh, hostInvReq))
	writeCmd(t, ctx, macWS, protocol.Command{
		Type:       "issue_enrollment_invite",
		HostInvite: &hostInvReq,
	})
	issuedEv := readEvent(t, ctx, macWS)
	if issuedEv.Type != "enrollment_invitation_issued" || issuedEv.EnrollmentInvitation == nil {
		t.Fatalf("in-band issue_enrollment_invite failed: %+v", issuedEv)
	}

	// 5. iPhone enrolls with the host-issued client invitation, resolves rendezvous, and pairs via Mode 1!
	iphone := newTestDevice(t, protocol.ClientRole)
	enrolledPhone := redeem(iphone, *issuedEv.EnrollmentInvitation)
	if enrolledPhone.Type != "enrolled" || enrolledPhone.DeviceID != iphone.dev.ID() {
		t.Fatalf("iPhone enrollment failed: %+v", enrolledPhone)
	}

	phoneWS, _ := registerWS(iphone, false)
	defer phoneWS.CloseNow()

	writeCmd(t, ctx, phoneWS, protocol.Command{Type: "lookup_rendezvous", RendezvousID: rid})
	rzEv := readEvent(t, ctx, phoneWS)
	if rzEv.Type != "rendezvous_result" || !bytes.Equal(rzEv.SealedPayload, sealedBlob) {
		t.Fatalf("lookup_rendezvous failed: %+v", rzEv)
	}

	writeCmd(t, ctx, phoneWS, protocol.Command{Type: "lookup", PeerID: macHost.dev.ID()})
	presEv := readEvent(t, ctx, phoneWS)
	if presEv.Type != "presence" || presEv.Online == nil || !*presEv.Online {
		t.Fatalf("expected Mac presence=true, got %+v", presEv)
	}

	clientNonce := bytes.Repeat([]byte{0x11}, 32)
	hostNonce := bytes.Repeat([]byte{0x22}, 32)
	sessionID := bytes.Repeat([]byte{0x44}, 32)
	approvalNonce := bytes.Repeat([]byte{0x55}, 32)

	hello := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               1,
		Role:               protocol.ClientRole,
		Mode:               1,
		SenderPublicKey:    iphone.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		EphemeralPublicKey: bytes.Repeat([]byte{0x01}, 32),
		DeviceName:         "iPhone Client",
		AuthenticationCode: bytes.Repeat([]byte{0xaa}, 32),
	}, iphone)
	writeCmd(t, ctx, phoneWS, protocol.Command{Type: "open", PeerID: macHost.dev.ID(), Envelope: &hello})

	openedEv := readEvent(t, ctx, phoneWS)
	reqEv := readEvent(t, ctx, macWS)
	if openedEv.Type != "opened" || reqEv.Type != "session_requested" || openedEv.RouteID != reqEv.RouteID {
		t.Fatalf("open mismatch: opened=%+v requested=%+v", openedEv, reqEv)
	}
	routeID := openedEv.RouteID

	// Kind 2 (Host hello) -> Kind 3 (Client proof) -> Kind 6 (Host approval challenge) -> Kind 7 (Client ack) -> Kind 4 (Accepted) -> Kind 5 (SDP Offer)
	resp := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               2,
		Role:               protocol.HostRole,
		Mode:               1,
		SenderPublicKey:    macHost.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		HostNonce:          hostNonce,
		SessionID:          sessionID,
		EphemeralPublicKey: bytes.Repeat([]byte{0x02}, 32),
		DeviceName:         "Mac Studio",
		AuthenticationCode: bytes.Repeat([]byte{0xbb}, 32),
	}, macHost)
	writeCmd(t, ctx, macWS, protocol.Command{Type: "relay", RouteID: routeID, Envelope: &resp})
	if ev := readEvent(t, ctx, phoneWS); ev.Type != "handshake" || ev.Envelope.Kind != 2 {
		t.Fatalf("expected Kind 2 handshake, got %+v", ev)
	}

	proof := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               3,
		Role:               protocol.ClientRole,
		Mode:               1,
		SenderPublicKey:    iphone.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		HostNonce:          hostNonce,
		SessionID:          sessionID,
		EphemeralPublicKey: hello.EphemeralPublicKey,
		DeviceName:         hello.DeviceName,
		AuthenticationCode: bytes.Repeat([]byte{0xcc}, 32),
	}, iphone)
	writeCmd(t, ctx, phoneWS, protocol.Command{Type: "relay", RouteID: routeID, Envelope: &proof})
	if ev := readEvent(t, ctx, macWS); ev.Type != "handshake" || ev.Envelope.Kind != 3 {
		t.Fatalf("expected Kind 3 handshake, got %+v", ev)
	}

	// Open a one-shot Mac socket during Phase 6 approval to withdraw_rendezvous without dropping macWS!
	oneShotMacWS, _ := registerWS(macHost, true)
	writeCmd(t, ctx, oneShotMacWS, protocol.Command{Type: "withdraw_rendezvous", RendezvousID: rid})
	if ev := readEvent(t, ctx, oneShotMacWS); ev.Type != "rendezvous_withdrawn" {
		t.Fatalf("expected rendezvous_withdrawn, got %+v", ev)
	}
	_ = oneShotMacWS.CloseNow()

	appChallenge := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               6,
		Role:               protocol.HostRole,
		Mode:               1,
		SenderPublicKey:    macHost.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		HostNonce:          hostNonce,
		SessionID:          sessionID,
		ApprovalNonce:      approvalNonce,
		AuthenticationCode: bytes.Repeat([]byte{0xdd}, 32),
	}, macHost)
	writeCmd(t, ctx, macWS, protocol.Command{Type: "relay", RouteID: routeID, Envelope: &appChallenge})
	if ev := readEvent(t, ctx, phoneWS); ev.Type != "handshake" || ev.Envelope.Kind != 6 {
		t.Fatalf("expected Kind 6 handshake, got %+v", ev)
	}

	appAck := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               7,
		Role:               protocol.ClientRole,
		Mode:               1,
		SenderPublicKey:    iphone.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		HostNonce:          hostNonce,
		SessionID:          sessionID,
		ApprovalNonce:      approvalNonce,
		AuthenticationCode: bytes.Repeat([]byte{0xee}, 32),
	}, iphone)
	writeCmd(t, ctx, phoneWS, protocol.Command{Type: "relay", RouteID: routeID, Envelope: &appAck})
	if ev := readEvent(t, ctx, macWS); ev.Type != "handshake" || ev.Envelope.Kind != 7 {
		t.Fatalf("expected Kind 7 handshake, got %+v", ev)
	}

	ready := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               4,
		Role:               protocol.HostRole,
		Mode:               1,
		SenderPublicKey:    macHost.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		HostNonce:          hostNonce,
		SessionID:          sessionID,
		AuthenticationCode: bytes.Repeat([]byte{0xff}, 32),
	}, macHost)
	writeCmd(t, ctx, macWS, protocol.Command{Type: "relay", RouteID: routeID, Envelope: &ready})
	if ev := readEvent(t, ctx, macWS); ev.Type != "accepted" {
		t.Fatalf("expected host accepted, got %+v", ev)
	}
	if ev := readEvent(t, ctx, phoneWS); ev.Type != "accepted" {
		t.Fatalf("expected client accepted, got %+v", ev)
	}

	sdpOffer := "v=0\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\n"
	sigOffer := signEnvelope(protocol.Envelope{
		Version:            1,
		Kind:               5,
		Role:               protocol.HostRole,
		Mode:               1,
		SenderPublicKey:    macHost.pub,
		HostPublicKey:      macHost.pub,
		ClientPublicKey:    iphone.pub,
		CredentialID:       pairingInvID,
		ClientNonce:        clientNonce,
		HostNonce:          hostNonce,
		SessionID:          sessionID,
		Sequence:           1,
		ICEGeneration:      1,
		SignalType:         1,
		SDP:                sdpOffer,
		AuthenticationCode: bytes.Repeat([]byte{0x12}, 32),
	}, macHost)
	writeCmd(t, ctx, macWS, protocol.Command{Type: "relay", RouteID: routeID, Envelope: &sigOffer})
	if ev := readEvent(t, ctx, phoneWS); ev.Type != "signal" || ev.Envelope.SDP != sdpOffer {
		t.Fatalf("expected WebRTC SDP offer signal, got %+v", ev)
	}

	writeCmd(t, ctx, phoneWS, protocol.Command{Type: "end", RouteID: routeID})
	if ev := readEvent(t, ctx, macWS); ev.Type != "route_closed" || ev.Code != "ended" {
		t.Fatalf("expected route_closed ended on Mac, got %+v", ev)
	}
	if ev := readEvent(t, ctx, phoneWS); ev.Type != "route_closed" || ev.Code != "ended" {
		t.Fatalf("expected route_closed ended on iPhone, got %+v", ev)
	}

	// 6. Hot-reload revocation: remove iPhone from config.json on disk, trigger reload, verify iPhone cannot re-register!
	if _, err := config.UpdateConfigFileAtomic(cfgPath, func(c *config.Config) error {
		_, remErr := c.RemoveAllowedDevice(iphone.dev.ID())
		return remErr
	}); err != nil {
		t.Fatal(err)
	}
	revokedWS := dialWS(ctx)
	revCh := *readEvent(t, ctx, revokedWS).Challenge
	writeCmd(t, ctx, revokedWS, protocol.Command{
		Type: "register",
		Registration: &protocol.Registration{
			DeviceID:  iphone.dev.ID(),
			Signature: ed25519.Sign(iphone.priv, auth.RegistrationInput(revCh, iphone.dev)),
		},
	})
	if _, _, err := revokedWS.Read(ctx); err == nil {
		t.Fatal("expected revoked iPhone registration to be rejected immediately via hot-reload")
	}
	_ = revokedWS.CloseNow()
}
