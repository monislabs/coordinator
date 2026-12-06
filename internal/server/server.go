// Package server implements the TLS 1.2/1.3 WebSocket signaling coordinator (/v1/ws, /healthz)
// with closed Ed25519 allowlist admission, single-use enrollment redemption, zero-knowledge
// optical pairing rendezvous, and end-to-end signed WebRTC ICE/SDP envelope routing.
package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/monislabs/coordinator/internal/auth"
	"github.com/monislabs/coordinator/internal/config"
	"github.com/monislabs/coordinator/internal/protocol"
	"github.com/monislabs/coordinator/internal/rendezvous"
)

const (
	outboxSize  = 16
	challengeTTL = 30 * time.Second
	authTimeout  = 15 * time.Second
)

// Options configures coordinator runtime behavior.
type Options struct {
	// AllowInsecureLoopback permits plaintext WebSocket connections ONLY when enabled
	// AND the remote socket peer is a literal loopback IP (127.0.0.1 or ::1).
	// X-Forwarded-* headers never authorize plaintext.
	AllowInsecureLoopback bool

	// Now supplies the current wall clock (defaults to time.Now; overridable in tests).
	Now func() time.Time

	// PingInterval sets the server-to-client WebSocket ping interval (defaults to 20s).
	PingInterval time.Duration

	// ConfigPath, when non-empty, enables POSIX advisory file-locked hot reload and
	// atomic persistence for single-use enrollment invitations.
	ConfigPath string

	// PersistConfig is an optional test hook overriding disk persistence.
	PersistConfig func(config.Config) error
}

// Counters exposes aggregate secret-free operational counters.
type Counters struct {
	Connections         int    `json:"connections"`
	OnlineDevices       int    `json:"online_devices"`
	PendingSessions     int    `json:"pending_sessions"`
	ActiveSessions      int    `json:"active_sessions"`
	IngressBytes        uint64 `json:"ingress_bytes"`
	EgressBytes         uint64 `json:"egress_bytes"`
	RoutedEnvelopes     uint64 `json:"routed_envelopes"`
	RejectedMessages    uint64 `json:"rejected_messages"`
	RejectedConnections uint64 `json:"rejected_connections"`
}

type peer struct {
	ctx        context.Context
	cancel     context.CancelFunc
	out        chan []byte
	pingNow    chan struct{}
	id         string
	device     auth.Device
	challenge  protocol.Challenge
	registered bool
	oneShot    bool
	msgRate    tokenBucket
}

type session struct {
	id             string
	host           *peer
	client         *peer
	hello          protocol.Envelope
	response       protocol.Envelope
	approvalNonce  []byte
	phase          uint64 // expected next kind: 2 hello, 3 proof, 6/7 pairing approval, 4 ready, 5 active
	deadline       time.Time
	hostSequence   uint64
	clientSequence uint64
	generation     uint64
	awaitingAnswer bool
}

// Server coordinates authenticated signaling over /v1/ws without relaying media.
type Server struct {
	mu              sync.Mutex
	cfg             config.Config
	opts            Options
	allowed         map[string]auth.Device
	online          map[string]*peer
	peers           map[*peer]bool
	sessions        map[string]*session
	nonces          map[string]time.Time
	rendezvous      *rendezvous.Store
	hostInviteRates map[string]*tokenBucket
	ipConnRates     map[string]*tokenBucket
	connections     int
	wsConnsByIP     map[string]int
	closed          bool
	ingress         tokenBucket
	egress          tokenBucket
	messages        tokenBucket
	stats           Counters
}

// New validates c and initializes a coordinator Server.
func New(c config.Config, opts Options) (*Server, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.ConfigPath) != "" && opts.PersistConfig == nil {
		if err := config.VerifyConfigPersistenceAccess(opts.ConfigPath); err != nil {
			return nil, err
		}
	}
	c = c.Clone()
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = 20 * time.Second
	}
	now := opts.Now()
	s := &Server{
		cfg:             c,
		opts:            opts,
		allowed:         make(map[string]auth.Device, len(c.Devices)),
		online:          make(map[string]*peer),
		peers:           make(map[*peer]bool),
		sessions:        make(map[string]*session),
		nonces:          make(map[string]time.Time),
		rendezvous:      rendezvous.NewStore(),
		hostInviteRates: make(map[string]*tokenBucket),
		ipConnRates:     make(map[string]*tokenBucket),
		wsConnsByIP:     make(map[string]int),
		ingress:         newBucket(c.Limits.SignalBytesPerSecond, c.Limits.SignalBurstBytes, now),
		egress:          newBucket(c.Limits.SignalBytesPerSecond, c.Limits.SignalBurstBytes, now),
		messages:        newBucket(c.Limits.MessagesPerSecond, c.Limits.MessageBurst, now),
	}
	for _, d := range c.Devices {
		d.PublicKey = append([]byte(nil), d.PublicKey...)
		d.PQCPublicKey = append([]byte(nil), d.PQCPublicKey...)
		s.allowed[d.ID()] = d
	}
	return s, nil
}

// ServeHTTP handles GET /healthz and GET /v1/ws.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" && r.URL.RawQuery == "" {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if closed {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("{\"status\":\"stopping\"}\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/v1/ws" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.TLS == nil {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if !s.opts.AllowInsecureLoopback || ip == nil || !ip.IsLoopback() {
			http.Error(w, "TLS required", http.StatusUpgradeRequired)
			return
		}
	}

	wsIPKey := clientRateKey(r)
	s.mu.Lock()
	now := s.opts.Now()
	if s.cfg.Deployment != nil && !s.cfg.Deployment.AllowsOriginHeader(r.Header) {
		s.stats.RejectedConnections++
		s.mu.Unlock()
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	if !s.allowIPHandshakeLocked(wsIPKey, now) {
		s.stats.RejectedConnections++
		s.mu.Unlock()
		http.Error(w, "rate_limited", http.StatusTooManyRequests)
		return
	}
	if s.closed || s.connections >= s.cfg.Limits.Connections || s.wsConnsByIP[wsIPKey] >= maxWSConnsPerIP {
		s.stats.RejectedConnections++
		s.mu.Unlock()
		http.Error(w, "capacity", http.StatusServiceUnavailable)
		return
	}
	s.connections++
	s.wsConnsByIP[wsIPKey]++
	var originPatterns []string
	if s.cfg.Deployment != nil {
		originPatterns = s.cfg.Deployment.OriginHostPatterns()
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.connections--
		if next := s.wsConnsByIP[wsIPKey] - 1; next <= 0 {
			delete(s.wsConnsByIP, wsIPKey)
		} else {
			s.wsConnsByIP[wsIPKey] = next
		}
		s.mu.Unlock()
	}()

	acceptOpts := &websocket.AcceptOptions{
		Subprotocols:    []string{protocol.WebSocketSubprotocol},
		CompressionMode: websocket.CompressionDisabled,
		OriginPatterns:  originPatterns,
	}
	c, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		return
	}
	defer c.CloseNow()
	if c.Subprotocol() != protocol.WebSocketSubprotocol {
		_ = c.Close(websocket.StatusPolicyViolation, "subprotocol_required")
		return
	}
	c.SetReadLimit(protocol.MaxMessageBytes)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	peerNow := s.opts.Now()
	p := &peer{
		ctx:     ctx,
		cancel:  cancel,
		out:     make(chan []byte, outboxSize),
		pingNow: make(chan struct{}, 1),
		msgRate: newBucket(perPeerMsgRate, perPeerMsgBurst, peerNow),
	}
	s.peers[p] = true
	audience := s.cfg.Audience
	s.mu.Unlock()
	defer s.detach(p)

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return
	}
	challenge := protocol.Challenge{
		Version:   1,
		Audience:  audience,
		Nonce:     nonce,
		ExpiresAt: peerNow.Add(challengeTTL).Unix(),
	}
	p.challenge = challenge

	authCtx, authCancel := context.WithTimeout(ctx, authTimeout)
	defer authCancel()

	if err := s.writeInitial(authCtx, c, protocol.Event{Type: "challenge", Challenge: &challenge}); err != nil {
		return
	}
	cmd, err := s.read(authCtx, c, p)
	if err != nil {
		_ = c.Close(websocket.StatusPolicyViolation, "authentication_failed")
		return
	}

	switch cmd.Type {
	case "enroll":
		deviceID, role, deploymentID, errCode := s.redeemEnrollment(cmd.Enrollment, challenge)
		if errCode != "" {
			s.mu.Lock()
			s.stats.RejectedMessages++
			s.mu.Unlock()
			_ = s.writeInitial(authCtx, c, protocol.Event{Type: "error", Code: errCode})
			_ = c.Close(websocket.StatusPolicyViolation, errCode)
			return
		}
		if err := s.writeInitial(authCtx, c, protocol.Event{
			Type:         "enrolled",
			DeviceID:     deviceID,
			Role:         role,
			DeploymentID: deploymentID,
		}); err != nil {
			return
		}
		_ = c.Close(websocket.StatusNormalClosure, "enrolled")
		return

	case "issue_enrollment_invite", "issue_client_invitation":
		wire, deviceID, deploymentID, errCode := s.issueHostEnrollmentInvitation(cmd.HostInvite, challenge)
		if errCode != "" {
			s.mu.Lock()
			s.stats.RejectedMessages++
			s.mu.Unlock()
			_ = s.writeInitial(authCtx, c, protocol.Event{Type: "error", Code: errCode})
			_ = c.Close(websocket.StatusPolicyViolation, errCode)
			return
		}
		if err := s.writeInitial(authCtx, c, protocol.Event{
			Type:                 "enrollment_invitation_issued",
			DeviceID:             deviceID,
			Role:                 protocol.ClientRole,
			DeploymentID:         deploymentID,
			EnrollmentInvitation: &wire,
		}); err != nil {
			return
		}
		_ = c.Close(websocket.StatusNormalClosure, "enrollment_invitation_issued")
		return
	}

	if cmd.Type != "register" || !s.register(p, cmd.Registration, challenge) {
		_ = c.Close(websocket.StatusPolicyViolation, "authentication_failed")
		return
	}
	if err := s.writeInitial(authCtx, c, protocol.Event{Type: "registered", DeviceID: p.id, Role: p.device.Role}); err != nil {
		return
	}
	authCancel()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		s.writeLoop(ctx, c, p)
	}()
	defer func() {
		cancel()
		_ = c.CloseNow()
		<-writerDone
	}()

	for {
		cmd, err := s.read(ctx, c, p)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.sweepLocked(s.opts.Now())
		code := s.handleLocked(p, cmd)
		if code != "" {
			s.stats.RejectedMessages++
			if s.emitLocked(delivery{p, protocol.Event{Type: "error", RouteID: cmd.RouteID, Code: code}}) != nil {
				p.cancel()
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) allowIPHandshakeLocked(ipKey string, now time.Time) bool {
	if b := s.ipConnRates[ipKey]; b != nil {
		return b.take(1, now)
	}
	if len(s.ipConnRates) >= 4096 {
		for k, b := range s.ipConnRates {
			if !now.Before(b.last) && now.Sub(b.last) >= rateEntryIdleTTL {
				delete(s.ipConnRates, k)
			}
		}
		if len(s.ipConnRates) >= 4096 {
			return false
		}
	}
	b := newBucket(perIPConnRate, perIPConnBurst, now)
	_ = b.take(1, now)
	s.ipConnRates[ipKey] = &b
	return true
}

func (s *Server) read(ctx context.Context, c *websocket.Conn, p *peer) (protocol.Command, error) {
	typ, b, err := c.Read(ctx)
	if err != nil {
		return protocol.Command{}, err
	}
	s.mu.Lock()
	now := s.opts.Now()
	s.stats.IngressBytes += uint64(len(b))
	allowed := p.msgRate.take(1, now) && s.ingress.take(len(b), now) && s.messages.take(1, now)
	s.mu.Unlock()

	var cmd protocol.Command
	if typ != websocket.MessageText || !allowed || protocol.DecodeStrictJSON(b, &cmd) != nil || !cmd.ValidShape() {
		s.mu.Lock()
		s.stats.RejectedMessages++
		s.mu.Unlock()
		return cmd, errors.New("invalid or rate-limited command")
	}
	return cmd, nil
}

func (s *Server) applyConfigLocked(cfg config.Config) {
	s.cfg = cfg.Clone()
	nextAllowed := make(map[string]auth.Device, len(s.cfg.Devices))
	for _, d := range s.cfg.Devices {
		d.PublicKey = append([]byte(nil), d.PublicKey...)
		d.PQCPublicKey = append([]byte(nil), d.PQCPublicKey...)
		nextAllowed[d.ID()] = d
	}
	s.allowed = nextAllowed

	for peerItem := range s.peers {
		if !peerItem.registered {
			continue
		}
		d, ok := s.allowed[peerItem.id]
		pqcMismatch := len(d.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(d.PQCPublicKey, peerItem.device.PQCPublicKey) != 1
		if !ok || d.Role != peerItem.device.Role || !bytes.Equal(d.PublicKey, peerItem.device.PublicKey) || pqcMismatch {
			peerItem.cancel()
			if s.online[peerItem.id] == peerItem {
				delete(s.online, peerItem.id)
			}
		}
	}
}

func (s *Server) reloadConfigFromDiskLocked() error {
	if strings.TrimSpace(s.opts.ConfigPath) == "" {
		return nil
	}
	return config.WithConfigFileLock(s.opts.ConfigPath, func() error {
		diskCfg, err := config.LoadConfigFile(s.opts.ConfigPath)
		if err != nil {
			return err
		}
		if !s.cfg.SameStaticServiceConfig(diskCfg) {
			return errors.New("static service configuration changed on disk; coordinator restart required")
		}
		s.applyConfigLocked(diskCfg)
		return nil
	})
}

func (s *Server) register(p *peer, reg *protocol.Registration, challenge protocol.Challenge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now()
	if reg == nil || s.closed || now.Unix() >= challenge.ExpiresAt {
		return false
	}
	hasNoPQC := len(reg.PQCPublicKey) == 0 && len(reg.PQCSignature) == 0
	hasFullPQC := len(reg.PQCPublicKey) == protocol.MLDSA65PublicKeySize && len(reg.PQCSignature) == protocol.MLDSA65SignatureSize
	if !hasNoPQC && !hasFullPQC {
		return false
	}
	if err := s.reloadConfigFromDiskLocked(); err != nil {
		return false
	}
	d, ok := s.allowed[reg.DeviceID]
	if !ok {
		return false
	}
	if len(reg.PublicKey) > 0 && !bytes.Equal(reg.PublicKey, d.PublicKey) {
		return false
	}
	if reg.Role != 0 && reg.Role != d.Role {
		return false
	}
	if len(d.PQCPublicKey) > 0 || hasFullPQC {
		if !hasFullPQC {
			return false
		}
		if len(d.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(d.PQCPublicKey, reg.PQCPublicKey) != 1 {
			return false
		}
		dForSig := d
		dForSig.PQCPublicKey = append([]byte(nil), reg.PQCPublicKey...)
		if !auth.VerifyHybridRegistration(challenge, dForSig, reg.Signature, reg.PQCSignature, now) {
			return false
		}
		if len(d.PQCPublicKey) == 0 {
			d.PQCPublicKey = dForSig.PQCPublicKey
			s.pinDevicePQCPublicKeyBestEffortLocked(reg.DeviceID, d.PQCPublicKey)
		}
	} else {
		if !auth.VerifyRegistration(challenge, d, reg.Signature, now) {
			return false
		}
	}

	p.id = reg.DeviceID
	p.device = d
	p.registered = true
	p.oneShot = reg.OneShot
	s.peers[p] = true
	if p.oneShot {
		return true
	}

	if existing := s.online[reg.DeviceID]; existing != nil && existing != p {
		// Never evict a peer socket actively participating in a pairing handshake or live
		// WebRTC signaling route when a standby prewarm or one-shot rendezvous socket connects.
		if existing.ctx.Err() == nil && s.hasSessionForPeerLocked(existing) {
			if existing.pingNow != nil {
				select {
				case existing.pingNow <- struct{}{}:
				default:
				}
			}
			if d.Role == protocol.HostRole && !s.hasSessionForPeerLocked(p) {
				s.online[p.id] = p
			}
			return true
		}
		existing.cancel()
		delete(s.online, reg.DeviceID)
	}
	s.online[p.id] = p
	return true
}

func (s *Server) pinDevicePQCPublicKeyBestEffortLocked(deviceID string, pqcPub []byte) {
	cloned := append([]byte(nil), pqcPub...)
	if d, exists := s.allowed[deviceID]; exists && len(d.PQCPublicKey) == 0 {
		d.PQCPublicKey = cloned
		s.allowed[deviceID] = d
	}
	updatedMem := false
	for i := range s.cfg.Devices {
		if s.cfg.Devices[i].ID() == deviceID && len(s.cfg.Devices[i].PQCPublicKey) == 0 {
			s.cfg.Devices[i].PQCPublicKey = append([]byte(nil), cloned...)
			updatedMem = true
			break
		}
	}
	if !updatedMem {
		return
	}
	if s.opts.PersistConfig != nil {
		_ = s.opts.PersistConfig(s.cfg.Clone())
		return
	}
	if strings.TrimSpace(s.opts.ConfigPath) != "" {
		_ = config.WithConfigFileLock(s.opts.ConfigPath, func() error {
			diskCfg, err := config.LoadConfigFile(s.opts.ConfigPath)
			if err != nil || !s.cfg.SameStaticServiceConfig(diskCfg) {
				return err
			}
			changed := false
			for i := range diskCfg.Devices {
				if diskCfg.Devices[i].ID() == deviceID && len(diskCfg.Devices[i].PQCPublicKey) == 0 {
					diskCfg.Devices[i].PQCPublicKey = append([]byte(nil), cloned...)
					changed = true
					break
				}
			}
			if !changed {
				return nil
			}
			return config.WriteConfigAtomic(s.opts.ConfigPath, diskCfg)
		})
	}
}

func (s *Server) hasSessionForPeerLocked(target *peer) bool {
	if target == nil {
		return false
	}
	for _, r := range s.sessions {
		if r.host == target || r.client == target {
			return true
		}
	}
	return false
}

func (s *Server) redeemEnrollment(req *protocol.EnrollmentRedemption, challenge protocol.Challenge) (string, uint64, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", 0, "", "closed"
	}
	if req == nil || !auth.ValidEnrollmentRedemptionShape(*req) {
		return "", 0, "", "invalid_enrollment"
	}
	now := s.opts.Now()
	if now.Unix() >= challenge.ExpiresAt {
		return "", 0, "", "challenge_expired"
	}
	if strings.TrimSpace(s.opts.ConfigPath) == "" && s.opts.PersistConfig == nil {
		return "", 0, "", "enrollment_disabled"
	}
	nowUnix := uint64(now.Unix())

	var (
		admittedDeviceID     string
		admittedRole         uint64
		admittedDeploymentID string
		rejectCode           string
	)

	process := func(workingCfg *config.Config) error {
		if workingCfg.Deployment == nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		profile, _, err := workingCfg.ExportPublicProfile()
		if err != nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		profileDigest, err := profile.ProfileDigest()
		if err != nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		coordEndpoint, err := protocol.ValidateCoordinatorEndpointURL(profile.CoordinatorURL)
		if err != nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		if len(workingCfg.EnrollmentInvitations) == 0 {
			rejectCode = "enrollment_disabled"
			return nil
		}
		if req.DeploymentID != profile.DeploymentID ||
			!strings.EqualFold(req.ProfileDigest, profileDigest) ||
			req.CanonicalOrigin != coordEndpoint.CanonicalOrigin {
			rejectCode = "deployment_mismatch"
			return nil
		}

		invIdx := -1
		for i := range workingCfg.EnrollmentInvitations {
			if bytes.Equal(workingCfg.EnrollmentInvitations[i].InvitationID, req.InvitationID) {
				invIdx = i
				break
			}
		}
		if invIdx < 0 {
			rejectCode = "invitation_not_found"
			return nil
		}
		inv := workingCfg.EnrollmentInvitations[invIdx]
		if inv.Version != 1 ||
			inv.DeploymentID != profile.DeploymentID ||
			!strings.EqualFold(inv.ProfileDigest, profileDigest) ||
			inv.CanonicalOrigin != coordEndpoint.CanonicalOrigin {
			rejectCode = "deployment_mismatch"
			return nil
		}
		if req.Role != inv.IntendedRole {
			rejectCode = "role_mismatch"
			return nil
		}
		if req.InvitationExpiresAt != inv.ExpiresAt {
			rejectCode = "invalid_enrollment"
			return nil
		}
		if nowUnix >= inv.ExpiresAt {
			rejectCode = "invitation_expired"
			return nil
		}

		canonicalReq := *req
		canonicalReq.DeploymentID = profile.DeploymentID
		canonicalReq.ProfileDigest = profileDigest
		canonicalReq.CanonicalOrigin = coordEndpoint.CanonicalOrigin
		if verifyCode := auth.VerifyEnrollmentProofs(challenge, canonicalReq, inv.VerifierSHA256); verifyCode != "" {
			rejectCode = verifyCode
			return nil
		}

		candidateDevice := auth.Device{
			PublicKey:    append([]byte(nil), req.PublicKey...),
			PQCPublicKey: append([]byte(nil), req.PQCPublicKey...),
			Role:         req.Role,
		}
		deviceID := candidateDevice.ID()

		if inv.ConsumedAt != 0 {
			if inv.ConsumedByDeviceID != deviceID || !bytes.Equal(inv.ConsumedByPublicKey, req.PublicKey) {
				rejectCode = "invitation_already_consumed"
				return nil
			}
			stillAdmitted := false
			for _, existing := range workingCfg.Devices {
				if existing.ID() == deviceID && existing.Role == req.Role && bytes.Equal(existing.PublicKey, req.PublicKey) {
					if len(existing.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(existing.PQCPublicKey, req.PQCPublicKey) != 1 {
						rejectCode = "invalid_enrollment_signature"
						return nil
					}
					stillAdmitted = true
					break
				}
			}
			if !stillAdmitted {
				rejectCode = "device_revoked"
				return nil
			}
			s.applyConfigLocked(*workingCfg)
			admittedDeviceID = deviceID
			admittedRole = req.Role
			admittedDeploymentID = profile.DeploymentID
			return nil
		}

		alreadyInDevices := false
		for i := range workingCfg.Devices {
			existing := &workingCfg.Devices[i]
			if existing.ID() == deviceID {
				if existing.Role != req.Role || !bytes.Equal(existing.PublicKey, req.PublicKey) {
					rejectCode = "role_conflict"
					return nil
				}
				if len(existing.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(existing.PQCPublicKey, req.PQCPublicKey) != 1 {
					rejectCode = "invalid_enrollment_signature"
					return nil
				}
				if len(existing.PQCPublicKey) == 0 && len(req.PQCPublicKey) == protocol.MLDSA65PublicKeySize {
					existing.PQCPublicKey = append([]byte(nil), req.PQCPublicKey...)
				}
				alreadyInDevices = true
				break
			}
		}
		if !alreadyInDevices {
			if len(workingCfg.Devices) >= auth.MaxAllowedDevices {
				rejectCode = "allowlist_capacity"
				return nil
			}
			workingCfg.Devices = append(workingCfg.Devices, candidateDevice)
		}
		workingCfg.EnrollmentInvitations[invIdx].ConsumedAt = nowUnix
		workingCfg.EnrollmentInvitations[invIdx].ConsumedByDeviceID = deviceID
		workingCfg.EnrollmentInvitations[invIdx].ConsumedByPublicKey = append([]byte(nil), req.PublicKey...)
		workingCfg.PruneExpiredEnrollmentInvitations(now)
		if err := workingCfg.Validate(); err != nil {
			rejectCode = "enrollment_unavailable"
			return err
		}
		if s.opts.PersistConfig != nil {
			if err := s.opts.PersistConfig(*workingCfg); err != nil {
				rejectCode = "persistence_failed"
				return err
			}
		} else if strings.TrimSpace(s.opts.ConfigPath) != "" {
			if err := config.WriteConfigAtomic(s.opts.ConfigPath, *workingCfg); err != nil {
				rejectCode = "persistence_failed"
				return err
			}
		} else {
			rejectCode = "persistence_failed"
			return errors.New("durable config persistence not configured")
		}
		s.applyConfigLocked(*workingCfg)
		admittedDeviceID = deviceID
		admittedRole = req.Role
		admittedDeploymentID = profile.DeploymentID
		return nil
	}

	if strings.TrimSpace(s.opts.ConfigPath) != "" {
		err := config.WithConfigFileLock(s.opts.ConfigPath, func() error {
			diskCfg, loadErr := config.LoadConfigFile(s.opts.ConfigPath)
			if loadErr != nil {
				rejectCode = "persistence_failed"
				return loadErr
			}
			if !s.cfg.SameStaticServiceConfig(diskCfg) {
				rejectCode = "persistence_failed"
				return errors.New("static service configuration changed on disk; coordinator restart required")
			}
			return process(&diskCfg)
		})
		if err != nil && rejectCode == "" {
			rejectCode = "persistence_failed"
		}
	} else {
		workingCfg := s.cfg.Clone()
		_ = process(&workingCfg)
	}
	if rejectCode != "" {
		return "", 0, "", rejectCode
	}
	return admittedDeviceID, admittedRole, admittedDeploymentID, ""
}

func (s *Server) issueHostEnrollmentInvitation(
	req *protocol.HostEnrollmentInviteRequest,
	challenge protocol.Challenge,
) (protocol.ServiceEnrollmentInvitationWire, string, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issueHostEnrollmentInvitationLocked(req, challenge, false)
}

func (s *Server) issueHostEnrollmentInvitationLocked(
	req *protocol.HostEnrollmentInviteRequest,
	challenge protocol.Challenge,
	ignoreChallengeExpiry bool,
) (protocol.ServiceEnrollmentInvitationWire, string, string, string) {
	if s.closed {
		return protocol.ServiceEnrollmentInvitationWire{}, "", "", "closed"
	}
	if req == nil || !auth.ValidHostInviteRequestShape(*req) {
		return protocol.ServiceEnrollmentInvitationWire{}, "", "", "invalid_host_invite_request"
	}
	now := s.opts.Now()
	if !ignoreChallengeExpiry && now.Unix() >= challenge.ExpiresAt {
		return protocol.ServiceEnrollmentInvitationWire{}, "", "", "challenge_expired"
	}
	if strings.TrimSpace(s.opts.ConfigPath) == "" && s.opts.PersistConfig == nil {
		return protocol.ServiceEnrollmentInvitationWire{}, "", "", "enrollment_disabled"
	}
	nowUnix := uint64(now.Unix())

	var (
		issuedWire         protocol.ServiceEnrollmentInvitationWire
		issuedHostID       string
		issuedDeploymentID string
		rejectCode         string
	)

	process := func(workingCfg *config.Config) error {
		if workingCfg.Deployment == nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		profile, _, err := workingCfg.ExportPublicProfile()
		if err != nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		profileDigest, err := profile.ProfileDigest()
		if err != nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		coordEndpoint, err := protocol.ValidateCoordinatorEndpointURL(profile.CoordinatorURL)
		if err != nil {
			rejectCode = "enrollment_disabled"
			return nil
		}
		if req.DeploymentID != profile.DeploymentID ||
			!strings.EqualFold(req.ProfileDigest, profileDigest) ||
			req.CanonicalOrigin != coordEndpoint.CanonicalOrigin {
			rejectCode = "deployment_mismatch"
			return nil
		}

		var admittedHost *auth.Device
		for i := range workingCfg.Devices {
			d := &workingCfg.Devices[i]
			if d.ID() == req.DeviceID && bytes.Equal(d.PublicKey, req.PublicKey) {
				admittedHost = d
				break
			}
		}
		if admittedHost == nil {
			s.applyConfigLocked(*workingCfg)
			rejectCode = "host_not_admitted"
			return nil
		}
		if admittedHost.Role != protocol.HostRole {
			s.applyConfigLocked(*workingCfg)
			rejectCode = "forbidden_role"
			return nil
		}

		canonicalReq := *req
		canonicalReq.DeploymentID = profile.DeploymentID
		canonicalReq.ProfileDigest = profileDigest
		canonicalReq.CanonicalOrigin = coordEndpoint.CanonicalOrigin
		sigInput := auth.HostEnrollmentInviteInput(challenge, canonicalReq)
		if !ed25519.Verify(admittedHost.PublicKey, sigInput, req.Signature) {
			rejectCode = "invalid_host_invite_signature"
			return nil
		}
		if len(admittedHost.PQCPublicKey) > 0 || len(req.PQCPublicKey) > 0 || len(req.PQCSignature) > 0 {
			if len(req.PQCPublicKey) != protocol.MLDSA65PublicKeySize || len(req.PQCSignature) != protocol.MLDSA65SignatureSize {
				rejectCode = "invalid_host_invite_signature"
				return nil
			}
			if len(admittedHost.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(admittedHost.PQCPublicKey, req.PQCPublicKey) != 1 {
				rejectCode = "invalid_host_invite_signature"
				return nil
			}
			if !protocol.VerifyMLDSA65(req.PQCPublicKey, sigInput, req.PQCSignature) {
				rejectCode = "invalid_host_invite_signature"
				return nil
			}
			if len(admittedHost.PQCPublicKey) == 0 {
				admittedHost.PQCPublicKey = append([]byte(nil), req.PQCPublicKey...)
			}
		}

		maxExpiresAt := nowUnix + uint64(protocol.MaxInvitationLifetime/time.Second)
		if req.PairingExpiresAt <= nowUnix || req.PairingExpiresAt > maxExpiresAt {
			rejectCode = "invalid_pairing_context"
			return nil
		}
		effectiveExpiresAt := nowUnix + req.RequestedTTLSeconds
		if req.PairingExpiresAt < effectiveExpiresAt {
			effectiveExpiresAt = req.PairingExpiresAt
		}
		if effectiveExpiresAt <= nowUnix {
			rejectCode = "invalid_pairing_context"
			return nil
		}
		ttl := time.Duration(effectiveExpiresAt-nowUnix) * time.Second

		nonceKey := "host_invite:" + req.DeviceID + ":" +
			hex.EncodeToString(challenge.Nonce) + ":" +
			hex.EncodeToString(req.PairingInvitationID) + ":" +
			hex.EncodeToString(req.Signature[:16])
		if _, used := s.nonces[nonceKey]; used {
			rejectCode = "replay"
			return nil
		}

		rateBucket := s.hostInviteRates[req.DeviceID]
		if rateBucket == nil {
			b := newBucket(1, int64(auth.MaxActiveHostEnrollmentInvitations), now)
			rateBucket = &b
			s.hostInviteRates[req.DeviceID] = rateBucket
		}
		if !rateBucket.take(1, now) {
			rejectCode = "rate_limited"
			return nil
		}

		workingCfg.PruneExpiredEnrollmentInvitations(now)

		for _, inv := range workingCfg.EnrollmentInvitations {
			if len(inv.PairingInvitationID) == 16 && bytes.Equal(inv.PairingInvitationID, req.PairingInvitationID) {
				if inv.ConsumedAt != 0 || inv.IssuedByDeviceID != req.DeviceID {
					rejectCode = "pairing_invitation_already_used"
					return nil
				}
			}
		}

		// Supersede prior unconsumed pairing-bound invitations issued by this same host.
		filtered := make([]auth.EnrollmentInvitationRecord, 0, len(workingCfg.EnrollmentInvitations))
		for _, inv := range workingCfg.EnrollmentInvitations {
			if inv.ConsumedAt == 0 && inv.IssuedByDeviceID == req.DeviceID && len(inv.PairingInvitationID) == 16 {
				continue
			}
			filtered = append(filtered, inv)
		}
		workingCfg.EnrollmentInvitations = filtered

		activeForHost := 0
		for _, inv := range workingCfg.EnrollmentInvitations {
			if inv.ConsumedAt == 0 && inv.ExpiresAt > nowUnix && inv.IssuedByDeviceID == req.DeviceID {
				activeForHost++
			}
		}
		if activeForHost >= auth.MaxActiveHostEnrollmentInvitations {
			rejectCode = "host_invite_capacity"
			return nil
		}

		wire, _, issueErr := workingCfg.IssueHostBoundClientEnrollmentInvitation(
			req.DeviceID,
			req.PairingInvitationID,
			ttl,
			now,
		)
		if issueErr != nil {
			if len(workingCfg.EnrollmentInvitations) >= auth.MaxStoredEnrollmentInvitations {
				rejectCode = "invitation_capacity"
			} else {
				rejectCode = "enrollment_unavailable"
			}
			return issueErr
		}
		if err := workingCfg.Validate(); err != nil {
			rejectCode = "enrollment_unavailable"
			return err
		}
		if s.opts.PersistConfig != nil {
			if err := s.opts.PersistConfig(*workingCfg); err != nil {
				rejectCode = "persistence_failed"
				return err
			}
		} else if strings.TrimSpace(s.opts.ConfigPath) != "" {
			if err := config.WriteConfigAtomic(s.opts.ConfigPath, *workingCfg); err != nil {
				rejectCode = "persistence_failed"
				return err
			}
		} else {
			rejectCode = "persistence_failed"
			return errors.New("durable config persistence not configured")
		}
		s.applyConfigLocked(*workingCfg)
		if len(s.nonces) < s.cfg.Limits.NonceEntries {
			s.nonces[nonceKey] = now.Add(protocol.MaxInvitationLifetime)
		}
		issuedWire = wire
		issuedHostID = req.DeviceID
		issuedDeploymentID = profile.DeploymentID
		return nil
	}

	if strings.TrimSpace(s.opts.ConfigPath) != "" {
		err := config.WithConfigFileLock(s.opts.ConfigPath, func() error {
			diskCfg, loadErr := config.LoadConfigFile(s.opts.ConfigPath)
			if loadErr != nil {
				rejectCode = "persistence_failed"
				return loadErr
			}
			if !s.cfg.SameStaticServiceConfig(diskCfg) {
				rejectCode = "persistence_failed"
				return errors.New("static service configuration changed on disk; coordinator restart required")
			}
			return process(&diskCfg)
		})
		if err != nil && rejectCode == "" {
			rejectCode = "persistence_failed"
		}
	} else {
		workingCfg := s.cfg.Clone()
		_ = process(&workingCfg)
	}
	if rejectCode != "" {
		return protocol.ServiceEnrollmentInvitationWire{}, "", "", rejectCode
	}
	return issuedWire, issuedHostID, issuedDeploymentID, ""
}

func (s *Server) writeInitial(ctx context.Context, c *websocket.Conn, event protocol.Event) error {
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	s.mu.Lock()
	err = s.reserveEgressLocked(len(b))
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return c.Write(ctx, websocket.MessageText, b)
}

func (s *Server) writeLoop(ctx context.Context, c *websocket.Conn, p *peer) {
	defer p.cancel()
	interval := s.opts.PingInterval
	if interval <= 0 {
		interval = 20 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-p.out:
			writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.Write(writeCtx, websocket.MessageText, b)
			cancel()
			if err != nil {
				return
			}
		case <-p.pingNow:
			pingCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			err := c.Ping(pingCtx)
			cancel()
			if err != nil {
				return
			}
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.Ping(pingCtx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

type delivery struct {
	peer  *peer
	event protocol.Event
}

func (s *Server) emitLocked(items ...delivery) error {
	encoded := make([][]byte, len(items))
	counts := make(map[*peer]int, len(items))
	total := 0
	for i, item := range items {
		counts[item.peer]++
		if item.peer.ctx.Err() != nil || len(item.peer.out)+counts[item.peer] > cap(item.peer.out) {
			item.peer.cancel()
			return errors.New("backpressure")
		}
		b, err := json.Marshal(item.event)
		if err != nil || len(b) > protocol.MaxMessageBytes {
			return errors.New("message_size")
		}
		encoded[i] = b
		total += len(b)
	}
	if err := s.reserveEgressLocked(total); err != nil {
		return err
	}
	for i, item := range items {
		item.peer.out <- encoded[i]
	}
	return nil
}

func (s *Server) reserveEgressLocked(n int) error {
	if uint64(n) > uint64(s.cfg.Limits.SignalEgressBudgetBytes)-s.stats.EgressBytes {
		return errors.New("egress_budget")
	}
	if !s.egress.take(n, s.opts.Now()) {
		return errors.New("egress_rate")
	}
	s.stats.EgressBytes += uint64(n)
	return nil
}

func (s *Server) handleLocked(p *peer, cmd protocol.Command) string {
	isAuthorized := p.registered && p.id != "" && (s.online[p.id] == p || s.allowed[p.id].ID() == p.id)
	if s.closed || p.ctx.Err() != nil || !isAuthorized {
		return "closed"
	}
	switch cmd.Type {
	case "publish_rendezvous":
		if p.device.Role != protocol.HostRole || cmd.Rendezvous == nil {
			return "forbidden_role"
		}
		exp, errCode := s.rendezvous.Publish(
			p.id,
			cmd.Rendezvous.RendezvousID,
			cmd.Rendezvous.SealedPayload,
			cmd.Rendezvous.TTLSeconds,
			s.opts.Now(),
		)
		if errCode != "" {
			return errCode
		}
		if err := s.emitLocked(delivery{p, protocol.Event{
			Type:         "rendezvous_published",
			RendezvousID: cmd.Rendezvous.RendezvousID,
			ExpiresAt:    exp.Unix(),
		}}); err != nil {
			return err.Error()
		}

	case "withdraw_rendezvous":
		if p.device.Role != protocol.HostRole {
			return "forbidden_role"
		}
		if errCode := s.rendezvous.Withdraw(p.id, cmd.RendezvousID); errCode != "" {
			return errCode
		}
		if err := s.emitLocked(delivery{p, protocol.Event{
			Type:         "rendezvous_withdrawn",
			RendezvousID: cmd.RendezvousID,
		}}); err != nil {
			return err.Error()
		}

	case "lookup_rendezvous", "resolve_rendezvous":
		if p.device.Role != protocol.ClientRole {
			return "forbidden_role"
		}
		sealed, expUnix, errCode := s.rendezvous.Lookup(cmd.RendezvousID, s.opts.Now())
		if errCode != "" {
			return errCode
		}
		if err := s.emitLocked(delivery{p, protocol.Event{
			Type:          "rendezvous_result",
			RendezvousID:  cmd.RendezvousID,
			SealedPayload: sealed,
			ExpiresAt:     expUnix,
		}}); err != nil {
			return err.Error()
		}

	case "issue_enrollment_invite", "issue_client_invitation":
		if cmd.HostInvite == nil || cmd.HostInvite.DeviceID != p.id {
			return "invalid_host_invite_request"
		}
		if p.device.Role != protocol.HostRole {
			return "forbidden_role"
		}
		wire, deviceID, deploymentID, errCode := s.issueHostEnrollmentInvitationLocked(cmd.HostInvite, p.challenge, true)
		if errCode != "" {
			return errCode
		}
		if err := s.emitLocked(delivery{p, protocol.Event{
			Type:                 "enrollment_invitation_issued",
			DeviceID:             deviceID,
			Role:                 protocol.ClientRole,
			DeploymentID:         deploymentID,
			EnrollmentInvitation: &wire,
		}}); err != nil {
			return err.Error()
		}

	case "lookup":
		d, ok := s.allowed[cmd.PeerID]
		if !ok || d.Role == p.device.Role {
			return "peer_unavailable"
		}
		onlinePeer := s.online[cmd.PeerID]
		online := onlinePeer != nil && onlinePeer.ctx.Err() == nil && onlinePeer.device.Role != p.device.Role
		if !online {
			for candidate := range s.peers {
				if candidate.registered && !candidate.oneShot && candidate.id == cmd.PeerID &&
					candidate.ctx.Err() == nil && candidate.device.Role != p.device.Role {
					online = true
					break
				}
			}
		}
		if err := s.emitLocked(delivery{p, protocol.Event{Type: "presence", PeerID: cmd.PeerID, Online: &online}}); err != nil {
			return err.Error()
		}

	case "open":
		return s.openLocked(p, cmd)

	case "relay", "end":
		route := s.sessions[cmd.RouteID]
		if route == nil || (route.host != p && route.client != p) {
			return "unknown_route"
		}
		if cmd.Type == "end" {
			s.dropLocked(route, "ended")
			return ""
		}
		return s.relayLocked(p, route, *cmd.Envelope)

	default:
		return "invalid_command"
	}
	return ""
}

func (s *Server) openLocked(p *peer, cmd protocol.Command) string {
	host := s.online[cmd.PeerID]
	if host == nil || host.oneShot || host.ctx.Err() != nil || s.hasSessionForPeerLocked(host) {
		for candidate := range s.peers {
			if candidate.registered && !candidate.oneShot && candidate.id == cmd.PeerID &&
				candidate.device.Role == protocol.HostRole && candidate.ctx.Err() == nil && !s.hasSessionForPeerLocked(candidate) {
				host = candidate
				s.online[cmd.PeerID] = candidate
				break
			}
		}
	}
	if p.device.Role != protocol.ClientRole || host == nil || host.device.Role != protocol.HostRole || host.ctx.Err() != nil {
		return "peer_unavailable"
	}
	for _, r := range s.sessions {
		if r.client == p {
			return "device_busy"
		}
	}

	e := *cmd.Envelope
	if e.Kind != 1 || !bytes.Equal(e.ClientPublicKey, p.device.PublicKey) ||
		!bytes.Equal(e.HostPublicKey, host.device.PublicKey) ||
		(len(p.device.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(e.SenderPQCPublicKey, p.device.PQCPublicKey) != 1) ||
		e.VerifyForServer(true) != nil {
		return "invalid_envelope"
	}

	nonceKey := p.id + hex.EncodeToString(e.ClientNonce)
	if _, used := s.nonces[nonceKey]; used {
		return "replay"
	}
	if len(s.nonces) >= s.cfg.Limits.NonceEntries {
		return "nonce_capacity"
	}

	// Retire stale sessions belonging to this same authenticated client identity on reconnect.
	var staleClientPeers []*peer
	for _, r := range s.sessions {
		if r.client != nil && r.client != p && r.client.id == p.id {
			staleClientPeers = append(staleClientPeers, r.client)
			s.dropLocked(r, "peer_disconnected")
		}
	}
	for _, stalePeer := range staleClientPeers {
		stalePeer.cancel()
	}
	s.online[p.id] = p

	pending := 0
	for _, r := range s.sessions {
		if r.host == host || r.client == p {
			return "device_busy"
		}
		if r.phase != 5 {
			pending++
		}
	}
	if pending >= s.cfg.Limits.PendingSessions {
		return "pending_capacity"
	}

	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "unavailable"
	}
	r := &session{
		id:       hex.EncodeToString(id[:]),
		host:     host,
		client:   p,
		hello:    e,
		phase:    2,
		deadline: s.opts.Now().Add(time.Duration(s.cfg.Limits.PendingSeconds) * time.Second),
	}
	if _, collision := s.sessions[r.id]; collision {
		return "unavailable"
	}
	if err := s.emitLocked(
		delivery{p, protocol.Event{Type: "opened", RouteID: r.id, PeerID: host.id, ExpiresAt: r.deadline.Unix()}},
		delivery{host, protocol.Event{Type: "session_requested", RouteID: r.id, PeerID: p.id, Envelope: &e, ExpiresAt: r.deadline.Unix()}},
	); err != nil {
		return err.Error()
	}
	s.sessions[r.id] = r
	s.nonces[nonceKey] = s.opts.Now().Add(5 * time.Minute)
	s.stats.RoutedEnvelopes++
	return ""
}

func (r *session) matches(e protocol.Envelope) bool {
	if e.Mode != r.hello.Mode ||
		!bytes.Equal(e.HostPublicKey, r.hello.HostPublicKey) ||
		!bytes.Equal(e.ClientPublicKey, r.hello.ClientPublicKey) ||
		!bytes.Equal(e.ClientNonce, r.hello.ClientNonce) ||
		!bytes.Equal(e.CredentialID, r.hello.CredentialID) {
		return false
	}
	return r.phase == 2 || (bytes.Equal(e.HostNonce, r.response.HostNonce) && bytes.Equal(e.SessionID, r.response.SessionID))
}

func (s *Server) relayLocked(p *peer, r *session, e protocol.Envelope) string {
	if !bytes.Equal(e.SenderPublicKey, p.device.PublicKey) || e.Role != p.device.Role ||
		(len(p.device.PQCPublicKey) > 0 && subtle.ConstantTimeCompare(e.SenderPQCPublicKey, p.device.PQCPublicKey) != 1) ||
		e.VerifyForServer(true) != nil || !r.matches(e) {
		return "invalid_envelope"
	}
	// In Mode 1 human approval (phase 6), the host may send Kind 6 (approval challenge) or Kind 8 (pairing rejection).
	if r.hello.Mode == 1 && r.phase == 6 && e.Kind == 8 {
		if p != r.host {
			return "unexpected_role"
		}
		_ = s.emitLocked(delivery{r.client, protocol.Event{Type: "handshake", RouteID: r.id, Envelope: &e}})
		s.dropLocked(r, "pairing_rejected")
		s.stats.RoutedEnvelopes++
		return ""
	}
	if e.Kind != r.phase {
		return "unexpected_phase"
	}
	destination := r.client
	if p == r.client {
		destination = r.host
	}
	switch r.phase {
	case 2:
		if p != r.host {
			return "unexpected_role"
		}
		if len(r.hello.PQKEMPayload) == 0 {
			if len(e.PQKEMPayload) != 0 {
				return "invalid_envelope"
			}
		} else if len(e.SenderPQCPublicKey) > 0 && len(e.PQKEMPayload) != protocol.MLKEM768CiphertextSize {
			return "invalid_envelope"
		}
	case 3:
		if p != r.client || !bytes.Equal(e.EphemeralPublicKey, r.hello.EphemeralPublicKey) ||
			!bytes.Equal(e.PQKEMPayload, r.hello.PQKEMPayload) || e.DeviceName != r.hello.DeviceName {
			return "invalid_proof"
		}
	case 6:
		if r.hello.Mode != 1 || p != r.host || len(e.ApprovalNonce) != 32 {
			return "unexpected_role"
		}
	case 7:
		if r.hello.Mode != 1 || p != r.client || !bytes.Equal(e.ApprovalNonce, r.approvalNonce) {
			return "invalid_proof"
		}
	case 4:
		if p != r.host {
			return "unexpected_role"
		}
		active := 0
		for _, other := range s.sessions {
			if other.phase == 5 {
				active++
			}
		}
		if active >= s.cfg.Limits.ActiveSessions {
			s.dropLocked(r, "active_capacity")
			return "active_capacity"
		}
		deadline := s.opts.Now().Add(time.Duration(s.cfg.Limits.SessionSeconds) * time.Second)
		if err := s.emitLocked(
			delivery{r.host, protocol.Event{Type: "accepted", RouteID: r.id, Envelope: &e, ExpiresAt: deadline.Unix()}},
			delivery{r.client, protocol.Event{Type: "accepted", RouteID: r.id, Envelope: &e, ExpiresAt: deadline.Unix()}},
		); err != nil {
			s.dropLocked(r, "delivery_failed")
			return err.Error()
		}
		r.phase, r.deadline = 5, deadline
		s.stats.RoutedEnvelopes++
		return ""
	case 5:
		next := *r
		if !next.acceptSignal(e) {
			return "replay"
		}
		if err := s.emitLocked(delivery{destination, protocol.Event{Type: "signal", RouteID: r.id, Envelope: &e}}); err != nil {
			s.dropLocked(r, "delivery_failed")
			return err.Error()
		}
		*r = next
		s.stats.RoutedEnvelopes++
		return ""
	}
	if err := s.emitLocked(delivery{destination, protocol.Event{Type: "handshake", RouteID: r.id, Envelope: &e}}); err != nil {
		s.dropLocked(r, "delivery_failed")
		return err.Error()
	}
	switch r.phase {
	case 2:
		r.response = e
		r.phase = 3
	case 3:
		if r.hello.Mode == 1 {
			r.phase = 6
			r.deadline = s.opts.Now().Add(130 * time.Second)
		} else {
			r.phase = 4
		}
	case 6:
		r.approvalNonce = append([]byte(nil), e.ApprovalNonce...)
		r.phase = 7
	case 7:
		r.phase = 4
	}
	s.stats.RoutedEnvelopes++
	return ""
}

func (r *session) acceptSignal(e protocol.Envelope) bool {
	seq := &r.hostSequence
	if e.Role == protocol.ClientRole {
		seq = &r.clientSequence
	}
	if *seq == math.MaxUint64 || e.Sequence != *seq+1 {
		return false
	}
	switch e.SignalType {
	case 1:
		if r.awaitingAnswer || r.generation == math.MaxUint64 || e.ICEGeneration != r.generation+1 {
			return false
		}
		r.generation, r.awaitingAnswer = e.ICEGeneration, true
	case 2:
		if !r.awaitingAnswer || e.ICEGeneration != r.generation {
			return false
		}
		r.awaitingAnswer = false
	case 3:
		expected := r.generation
		if expected == 0 {
			expected = 1
		}
		if e.ICEGeneration != expected {
			return false
		}
	case 4:
	case 5, 6:
		if e.ICEGeneration < 1 {
			return false
		}
	default:
		return false
	}
	*seq = e.Sequence
	return true
}

func (s *Server) dropLocked(r *session, code string) {
	delete(s.sessions, r.id)
	for _, p := range []*peer{r.host, r.client} {
		if p.ctx.Err() == nil {
			if s.emitLocked(delivery{p, protocol.Event{Type: "route_closed", RouteID: r.id, Code: code}}) != nil {
				p.cancel()
			}
		}
	}
}

func (s *Server) detach(p *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.cancel()
	delete(s.peers, p)
	if s.online[p.id] == p {
		delete(s.online, p.id)
		if p.id != "" && s.allowed[p.id].ID() == p.id {
			var idleHostFallback *peer
			var sessionFallback *peer
			var anyFallback *peer
			for candidate := range s.peers {
				if candidate != p && candidate.registered && !candidate.oneShot && candidate.id == p.id && candidate.ctx.Err() == nil {
					if candidate.device.Role == protocol.HostRole && !s.hasSessionForPeerLocked(candidate) {
						idleHostFallback = candidate
						break
					}
					if s.hasSessionForPeerLocked(candidate) && sessionFallback == nil {
						sessionFallback = candidate
					}
					if anyFallback == nil {
						anyFallback = candidate
					}
				}
			}
			switch {
			case idleHostFallback != nil:
				s.online[p.id] = idleHostFallback
			case sessionFallback != nil:
				s.online[p.id] = sessionFallback
			case anyFallback != nil:
				s.online[p.id] = anyFallback
			}
		}
	}
	for _, r := range s.sessions {
		if r.host == p || r.client == p {
			s.dropLocked(r, "peer_disconnected")
		}
	}
}

func (s *Server) sweepLocked(now time.Time) {
	for _, r := range s.sessions {
		if !now.Before(r.deadline) {
			s.dropLocked(r, "expired")
		}
	}
	for key, until := range s.nonces {
		if !now.Before(until) {
			delete(s.nonces, key)
		}
	}
	for key, b := range s.hostInviteRates {
		if !now.Before(b.last) && now.Sub(b.last) >= rateEntryIdleTTL {
			delete(s.hostInviteRates, key)
		}
	}
	for key, b := range s.ipConnRates {
		if !now.Before(b.last) && now.Sub(b.last) >= rateEntryIdleTTL {
			delete(s.ipConnRates, key)
		}
	}
	s.rendezvous.Sweep(now)
}

// Sweep runs an immediate expiration sweep using opts.Now().
func (s *Server) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.opts.Now())
}

// Run drives background session/nonce/rendezvous expiration until ctx is canceled.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	defer s.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			s.sweepLocked(s.opts.Now())
			s.mu.Unlock()
		}
	}
}

// Close marks the server as stopping and cancels all active WebSocket connections.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for p := range s.peers {
		p.cancel()
	}
}

// Snapshot returns current secret-free operational counters.
func (s *Server) Snapshot() Counters {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	out.Connections = s.connections
	out.OnlineDevices = len(s.online)
	for _, r := range s.sessions {
		if r.phase == 5 {
			out.ActiveSessions++
		} else {
			out.PendingSessions++
		}
	}
	return out
}
