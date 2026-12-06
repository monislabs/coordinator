// Package config manages coordinator configuration validation, atomic 0600 JSON
// persistence with POSIX advisory file locks, self-signed P-256 PKI generation,
// and hot-reloadable allowlist state.
package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/monislabs/coordinator/internal/auth"
	"github.com/monislabs/coordinator/internal/protocol"
)

const (
	// DefaultStateDir is the standard persistent state directory for TLS keys and config.json.
	DefaultStateDir = "/var/lib/monis-coordinator"
	// DefaultConfigDir is the standard directory for optional static configuration overrides.
	DefaultConfigDir = "/etc/monis-coordinator"
	// DefaultAudience is the default v1 challenge-response audience for self-hosted deployments.
	DefaultAudience = "monis-selfhost"
	// DefaultDeploymentID is the default deployment identifier for self-hosted deployments.
	DefaultDeploymentID = "monis-selfhost"
	// DefaultDisplayName is the default human-readable server label shown in Monis apps.
	DefaultDisplayName = "Monis Self-Hosted"
	// DefaultWSSPort is the default TCP port for TLS 1.2/1.3 WebSocket signaling.
	DefaultWSSPort = 8443
	// DefaultSTUNPort is the default UDP port for RFC 5389 STUN Binding discovery.
	DefaultSTUNPort = 3478
)

// Limits configures bounded connection, session, nonce, and rate budgets.
type Limits struct {
	Connections             int   `json:"connections"`
	PendingSessions         int   `json:"pending_sessions"`
	ActiveSessions          int   `json:"active_sessions"`
	NonceEntries            int   `json:"nonce_entries"`
	MessagesPerSecond       int64 `json:"messages_per_second"`
	MessageBurst            int64 `json:"message_burst"`
	SignalBytesPerSecond    int64 `json:"signal_bytes_per_second"`
	SignalBurstBytes        int64 `json:"signal_burst_bytes"`
	SignalEgressBudgetBytes int64 `json:"signal_egress_budget_bytes"`
	PendingSeconds          int64 `json:"pending_seconds"`
	SessionSeconds          int64 `json:"session_seconds"`
}

// DeploymentConfig defines the public identity and TLS anchor metadata of a self-hosted coordinator.
type DeploymentConfig struct {
	DeploymentID      string   `json:"deployment_id"`
	Kind              string   `json:"kind"`
	DisplayName       string   `json:"display_name"`
	CoordinatorURL    string   `json:"coordinator_url"`
	AllowedOrigins    []string `json:"allowed_origins,omitempty"`
	AllowedRelayHosts []string `json:"allowed_relay_hosts"`
	PinnedCADER       string   `json:"pinned_ca_der,omitempty"`
}

// OriginHostPatterns returns WebSocket Origin host[:port] patterns accepted for this deployment.
func (d *DeploymentConfig) OriginHostPatterns() []string {
	if d == nil {
		return nil
	}
	if len(d.AllowedOrigins) > 0 {
		out := make([]string, 0, len(d.AllowedOrigins))
		for _, o := range d.AllowedOrigins {
			if _, hp, err := protocol.ValidateOriginString(o); err == nil {
				out = append(out, hp)
			}
		}
		return out
	}
	parsed, err := protocol.ValidateCoordinatorEndpointURL(d.CoordinatorURL)
	if err != nil {
		return nil
	}
	hp := protocol.URLHost(parsed.NormalizedHost)
	if parsed.HasExplicitPort {
		hp = fmt.Sprintf("%s:%d", hp, parsed.EffectivePort)
	}
	return []string{hp}
}

// AllowsOriginHeader checks any HTTP Origin header on /v1/ws against OriginHostPatterns.
// Native Apple URLSession/Network.framework clients omit Origin, which is permitted.
func (d *DeploymentConfig) AllowsOriginHeader(h http.Header) bool {
	if d == nil {
		return true
	}
	origins := h.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) > 1 {
		return false
	}
	_, reqHostPort, err := protocol.ValidateOriginString(origins[0])
	if err != nil {
		return false
	}
	for _, pattern := range d.OriginHostPatterns() {
		if strings.EqualFold(reqHostPort, pattern) {
			return true
		}
	}
	return false
}

// Config is the persistent coordinator state document stored with 0600 permissions.
type Config struct {
	Version               uint64                            `json:"version"`
	Audience              string                            `json:"audience"`
	Deployment            *DeploymentConfig                 `json:"deployment,omitempty"`
	Devices               []auth.Device                     `json:"devices"`
	EnrollmentInvitations []auth.EnrollmentInvitationRecord `json:"enrollment_invitations,omitempty"`
	Limits                Limits                            `json:"limits"`
}

// DefaultConfig returns production-ready defaults for a self-hosted coordinator.
func DefaultConfig() Config {
	return Config{
		Version:  1,
		Audience: DefaultAudience,
		Devices:  []auth.Device{},
		Limits: Limits{
			Connections:             64,
			PendingSessions:         8,
			ActiveSessions:          8,
			NonceEntries:            1024,
			MessagesPerSecond:       100,
			MessageBurst:            200,
			SignalBytesPerSecond:    256 * 1024,
			SignalBurstBytes:        1024 * 1024,
			SignalEgressBudgetBytes: 512 * 1024 * 1024,
			PendingSeconds:          30,
			SessionSeconds:          3600,
		},
	}
}

// LoadConfig strictly decodes and validates a bounded JSON configuration document (<= 1 MiB).
func LoadConfig(r io.Reader) (Config, error) {
	b, err := io.ReadAll(io.LimitReader(r, 1024*1024+1))
	if err != nil || len(b) > 1024*1024 {
		return Config{}, errors.New("cannot read bounded config")
	}
	c := DefaultConfig()
	if err := protocol.DecodeStrictJSON(b, &c); err != nil {
		return Config{}, err
	}
	if c.Devices == nil {
		c.Devices = []auth.Device{}
	}
	if c.Deployment != nil && c.Deployment.AllowedRelayHosts == nil {
		c.Deployment.AllowedRelayHosts = []string{}
	}
	return c, c.Validate()
}

// LoadConfigFile opens and strictly validates a JSON configuration file.
func LoadConfigFile(path string) (Config, error) {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	return LoadConfig(f)
}

// Validate checks every static and dynamic invariant of c.
func (c Config) Validate() error {
	if c.Version != 1 || len(c.Audience) < 3 || len(c.Audience) > 128 || strings.ContainsAny(c.Audience, "\x00\r\n \t") {
		return errors.New("invalid config version or audience")
	}
	if len(c.Devices) > auth.MaxAllowedDevices {
		return fmt.Errorf("allowlist exceeds %d devices", auth.MaxAllowedDevices)
	}
	seenDevices := make(map[string]bool, len(c.Devices))
	for _, d := range c.Devices {
		if len(d.PublicKey) != ed25519.PublicKeySize || (d.Role != protocol.HostRole && d.Role != protocol.ClientRole) ||
			(len(d.PQCPublicKey) != 0 && !protocol.ValidMLDSA65PublicKey(d.PQCPublicKey)) || seenDevices[d.ID()] {
			return errors.New("invalid or duplicate allowlisted device")
		}
		seenDevices[d.ID()] = true
	}

	l := c.Limits
	if l.Connections < 2 || l.Connections > 256 ||
		l.PendingSessions < 1 || l.PendingSessions > 128 ||
		l.ActiveSessions < 1 || l.ActiveSessions > 128 ||
		l.NonceEntries < 1 || l.NonceEntries > 65536 ||
		l.MessagesPerSecond < 1 || l.MessagesPerSecond > 10000 ||
		l.MessageBurst < 1 || l.MessageBurst > 20000 ||
		l.SignalBytesPerSecond < 1 || l.SignalBytesPerSecond > 64*1024*1024 ||
		l.SignalBurstBytes < protocol.MaxMessageBytes || l.SignalBurstBytes > 128*1024*1024 ||
		l.SignalEgressBudgetBytes < 1 || l.SignalEgressBudgetBytes > 1024*1024*1024*1024 ||
		l.PendingSeconds < 1 || l.PendingSeconds > 120 ||
		l.SessionSeconds < 1 || l.SessionSeconds > 14400 {
		return errors.New("invalid capacity limits")
	}

	var expectedDigest, expectedOrigin string
	if c.Deployment != nil {
		if err := c.validateDeployment(); err != nil {
			return err
		}
		prof, err := c.buildPublicServiceProfile()
		if err != nil {
			return err
		}
		expectedDigest, err = prof.ProfileDigest()
		if err != nil {
			return err
		}
		parsedCoord, err := protocol.ValidateCoordinatorEndpointURL(prof.CoordinatorURL)
		if err != nil {
			return err
		}
		expectedOrigin = parsedCoord.CanonicalOrigin
	}

	if len(c.EnrollmentInvitations) > auth.MaxStoredEnrollmentInvitations {
		return fmt.Errorf("enrollment_invitations exceeds %d entries", auth.MaxStoredEnrollmentInvitations)
	}
	seenInvites := make(map[string]bool, len(c.EnrollmentInvitations))
	for _, inv := range c.EnrollmentInvitations {
		if inv.Version != 1 || len(inv.InvitationID) != 16 || len(inv.VerifierSHA256) != 32 {
			return errors.New("invalid enrollment invitation version, invitation_id, or verifier_sha256")
		}
		if !protocol.IsValidDeploymentID(inv.DeploymentID) || !protocol.IsHex64(inv.ProfileDigest) || strings.TrimSpace(inv.CanonicalOrigin) == "" {
			return errors.New("invalid enrollment invitation deployment_id, profile_digest, or canonical_origin")
		}
		if (inv.IntendedRole != protocol.HostRole && inv.IntendedRole != protocol.ClientRole) || inv.ExpiresAt == 0 {
			return errors.New("invalid enrollment invitation intended_role or expires_at")
		}
		if inv.IssuedByDeviceID != "" {
			if !protocol.IsHex64(inv.IssuedByDeviceID) || inv.IntendedRole != protocol.ClientRole {
				return errors.New("host-issued enrollment invitation requires valid 64-char hex issued_by_device_id and client intended_role")
			}
		}
		if len(inv.PairingInvitationID) != 0 && len(inv.PairingInvitationID) != 16 {
			return errors.New("invalid enrollment invitation pairing_invitation_id length")
		}
		if c.Deployment != nil {
			if inv.DeploymentID != c.Deployment.DeploymentID {
				return errors.New("enrollment invitation deployment_id does not match deployment.deployment_id")
			}
			if inv.ProfileDigest != expectedDigest {
				return errors.New("enrollment invitation profile_digest does not match current deployment profile")
			}
			if inv.CanonicalOrigin != expectedOrigin {
				return errors.New("enrollment invitation canonical_origin does not match coordinator_url origin")
			}
		}
		idHex := inv.IDHex()
		if seenInvites[idHex] {
			return errors.New("duplicate enrollment invitation_id")
		}
		seenInvites[idHex] = true
		if inv.ConsumedAt == 0 {
			if inv.ConsumedByDeviceID != "" || len(inv.ConsumedByPublicKey) != 0 {
				return errors.New("unconsumed enrollment invitation must not have consumed_by fields")
			}
		} else {
			if len(inv.ConsumedByPublicKey) != ed25519.PublicKeySize {
				return errors.New("consumed enrollment invitation requires 32-byte consumed_by_public_key")
			}
			expectedID := (auth.Device{PublicKey: inv.ConsumedByPublicKey, Role: inv.IntendedRole}).ID()
			if inv.ConsumedByDeviceID != expectedID {
				return errors.New("consumed enrollment invitation consumed_by_device_id does not match consumed_by_public_key")
			}
		}
	}
	return nil
}

func (c Config) validateDeployment() error {
	d := c.Deployment
	if d == nil {
		return errors.New("missing deployment configuration")
	}
	trimmedID := strings.TrimSpace(d.DeploymentID)
	if trimmedID != d.DeploymentID || !protocol.IsValidDeploymentID(trimmedID) {
		return errors.New("invalid deployment.deployment_id (expected 3..64 chars in [0-9A-Za-z._-])")
	}
	if d.Kind != protocol.DeploymentKindSelfHosted {
		return errors.New("deployment.kind must be \"self_hosted\"")
	}
	trimmedName := strings.TrimSpace(d.DisplayName)
	if trimmedName == "" || len(trimmedName) > 80 || strings.ContainsAny(d.DisplayName, "\x00\r\n") {
		return errors.New("invalid deployment.display_name")
	}
	if _, err := protocol.ValidateCoordinatorEndpointURL(d.CoordinatorURL); err != nil {
		return err
	}
	if len(d.AllowedOrigins) > 8 {
		return errors.New("deployment.allowed_origins exceeds 8 entries")
	}
	seenOrigins := make(map[string]bool, len(d.AllowedOrigins))
	for _, rawOrigin := range d.AllowedOrigins {
		canonicalOrigin, _, err := protocol.ValidateOriginString(rawOrigin)
		if err != nil {
			return err
		}
		if seenOrigins[canonicalOrigin] {
			return errors.New("duplicate entry in deployment.allowed_origins")
		}
		seenOrigins[canonicalOrigin] = true
	}
	if len(d.AllowedRelayHosts) > 8 {
		return errors.New("deployment.allowed_relay_hosts exceeds 8 entries")
	}
	seenRelay := make(map[string]bool, len(d.AllowedRelayHosts))
	for _, rawRelay := range d.AllowedRelayHosts {
		parsed, err := protocol.ParseAndCanonicalizeRelayURI(rawRelay)
		if err != nil {
			return fmt.Errorf("invalid deployment.allowed_relay_hosts entry %q: %w", rawRelay, err)
		}
		if seenRelay[parsed.CanonicalURI] {
			return fmt.Errorf("duplicate relay endpoint in deployment.allowed_relay_hosts: %s", parsed.CanonicalURI)
		}
		seenRelay[parsed.CanonicalURI] = true
	}
	if d.PinnedCADER != "" {
		if _, _, err := protocol.ValidatePinnedCADER(d.PinnedCADER); err != nil {
			return err
		}
	}
	return nil
}

// Clone returns a deep copy of c safe for concurrent mutation.
func (c Config) Clone() Config {
	out := c
	if c.Deployment != nil {
		depCopy := *c.Deployment
		depCopy.AllowedOrigins = slices.Clone(c.Deployment.AllowedOrigins)
		if c.Deployment.AllowedRelayHosts != nil {
			depCopy.AllowedRelayHosts = slices.Clone(c.Deployment.AllowedRelayHosts)
		} else {
			depCopy.AllowedRelayHosts = []string{}
		}
		out.Deployment = &depCopy
	}
	out.Devices = make([]auth.Device, len(c.Devices))
	for i, d := range c.Devices {
		out.Devices[i] = auth.Device{
			PublicKey:    append([]byte(nil), d.PublicKey...),
			PQCPublicKey: append([]byte(nil), d.PQCPublicKey...),
			Role:         d.Role,
		}
	}
	out.EnrollmentInvitations = make([]auth.EnrollmentInvitationRecord, len(c.EnrollmentInvitations))
	for i, inv := range c.EnrollmentInvitations {
		out.EnrollmentInvitations[i] = auth.EnrollmentInvitationRecord{
			Version:             inv.Version,
			InvitationID:        append([]byte(nil), inv.InvitationID...),
			DeploymentID:        inv.DeploymentID,
			ProfileDigest:       inv.ProfileDigest,
			CanonicalOrigin:     inv.CanonicalOrigin,
			IntendedRole:        inv.IntendedRole,
			ExpiresAt:           inv.ExpiresAt,
			VerifierSHA256:      append([]byte(nil), inv.VerifierSHA256...),
			IssuedByDeviceID:    inv.IssuedByDeviceID,
			PairingInvitationID: append([]byte(nil), inv.PairingInvitationID...),
			ConsumedAt:          inv.ConsumedAt,
			ConsumedByDeviceID:  inv.ConsumedByDeviceID,
			ConsumedByPublicKey: append([]byte(nil), inv.ConsumedByPublicKey...),
		}
	}
	return out
}

// SameStaticServiceConfig reports whether two configs have identical static service settings,
// allowing only dynamic admission state (Devices and EnrollmentInvitations) to differ on hot reload.
func (c Config) SameStaticServiceConfig(other Config) bool {
	return c.Version == other.Version &&
		c.Audience == other.Audience &&
		reflect.DeepEqual(c.Deployment, other.Deployment) &&
		reflect.DeepEqual(c.Limits, other.Limits)
}

func (c Config) buildPublicServiceProfile() (protocol.PublicServiceProfile, error) {
	if c.Deployment == nil {
		return protocol.PublicServiceProfile{}, errors.New("config has no deployment block to export")
	}
	coordEndpoint, err := protocol.ValidateCoordinatorEndpointURL(c.Deployment.CoordinatorURL)
	if err != nil {
		return protocol.PublicServiceProfile{}, err
	}
	relays := make([]string, 0, len(c.Deployment.AllowedRelayHosts))
	for _, rawRelay := range c.Deployment.AllowedRelayHosts {
		parsed, err := protocol.ParseAndCanonicalizeRelayURI(rawRelay)
		if err != nil {
			return protocol.PublicServiceProfile{}, err
		}
		relays = append(relays, parsed.CanonicalURI)
	}
	raw := protocol.PublicServiceProfile{
		AllowedRelayHosts: relays,
		Audience:          c.Audience,
		CoordinatorURL:    coordEndpoint.CanonicalURL,
		DeploymentID:      strings.TrimSpace(c.Deployment.DeploymentID),
		DisplayName:       strings.TrimSpace(c.Deployment.DisplayName),
		Kind:              protocol.DeploymentKindSelfHosted,
		PinnedCADER:       c.Deployment.PinnedCADER,
		Version:           1,
	}
	return raw.Normalized()
}

// ExportPublicProfile validates c and returns the canonical PublicServiceProfile and formatted JSON.
func (c Config) ExportPublicProfile() (protocol.PublicServiceProfile, []byte, error) {
	if err := c.Validate(); err != nil {
		return protocol.PublicServiceProfile{}, nil, err
	}
	profile, err := c.buildPublicServiceProfile()
	if err != nil {
		return protocol.PublicServiceProfile{}, nil, err
	}
	encoded, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return protocol.PublicServiceProfile{}, nil, err
	}
	encoded = append(encoded, '\n')
	return profile, encoded, nil
}

// HasActiveEnrollmentInvitation reports whether at least one unconsumed, unexpired invitation exists.
func (c Config) HasActiveEnrollmentInvitation(now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	nowUnix := uint64(now.Unix())
	for _, inv := range c.EnrollmentInvitations {
		if inv.ConsumedAt == 0 && inv.ExpiresAt > nowUnix {
			return true
		}
	}
	return false
}

// PruneExpiredEnrollmentInvitations removes expired records from c.EnrollmentInvitations.
func (c *Config) PruneExpiredEnrollmentInvitations(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	nowUnix := uint64(now.Unix())
	kept := make([]auth.EnrollmentInvitationRecord, 0, len(c.EnrollmentInvitations))
	for _, inv := range c.EnrollmentInvitations {
		if inv.ExpiresAt > nowUnix {
			kept = append(kept, inv)
		}
	}
	c.EnrollmentInvitations = kept
}

// PruneMismatchedEnrollmentInvitations drops invitation records bound to an older
// deployment_id, canonical_origin, or profile_digest when re-running quickstart.
func (c *Config) PruneMismatchedEnrollmentInvitations() error {
	if c.Deployment == nil {
		c.EnrollmentInvitations = nil
		return nil
	}
	prof, err := c.buildPublicServiceProfile()
	if err != nil {
		return err
	}
	digest, err := prof.ProfileDigest()
	if err != nil {
		return err
	}
	coord, err := protocol.ValidateCoordinatorEndpointURL(prof.CoordinatorURL)
	if err != nil {
		return err
	}
	kept := make([]auth.EnrollmentInvitationRecord, 0, len(c.EnrollmentInvitations))
	for _, inv := range c.EnrollmentInvitations {
		if inv.DeploymentID == prof.DeploymentID &&
			inv.ProfileDigest == digest &&
			inv.CanonicalOrigin == coord.CanonicalOrigin {
			kept = append(kept, inv)
		}
	}
	c.EnrollmentInvitations = kept
	return nil
}

// IssueEnrollmentInvitation mints a single-use role- and deployment-bound invitation
// and appends only its one-way SHA-256 verifier to c.EnrollmentInvitations.
func (c *Config) IssueEnrollmentInvitation(
	role uint64,
	ttl time.Duration,
	now time.Time,
) (protocol.ServiceEnrollmentInvitationWire, auth.EnrollmentInvitationRecord, error) {
	if role != protocol.HostRole && role != protocol.ClientRole {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, errors.New("role must be host (1) or client (2)")
	}
	if ttl <= 0 || ttl > protocol.MaxInvitationLifetime {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, fmt.Errorf("invitation TTL must be > 0s and <= %s", protocol.MaxInvitationLifetime)
	}
	if now.IsZero() {
		now = time.Now()
	}
	profile, _, err := c.ExportPublicProfile()
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, fmt.Errorf("cannot issue enrollment invitation without a valid deployment block: %w", err)
	}
	profileDigest, err := profile.ProfileDigest()
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	coordEndpoint, err := protocol.ValidateCoordinatorEndpointURL(profile.CoordinatorURL)
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	c.PruneExpiredEnrollmentInvitations(now)
	if len(c.EnrollmentInvitations) >= auth.MaxStoredEnrollmentInvitations {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, fmt.Errorf("enrollment invitation capacity (%d) reached; revoke or wait for active invitations to expire", auth.MaxStoredEnrollmentInvitations)
	}
	invitationID := make([]byte, 16)
	if _, err := rand.Read(invitationID); err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	tokenSecret := make([]byte, 32)
	if _, err := rand.Read(tokenSecret); err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	expiresAt := uint64(now.UTC().Add(ttl).Unix())
	redemptionToken, err := auth.DeriveEnrollmentRedemptionToken(
		1,
		profile.DeploymentID,
		coordEndpoint.CanonicalOrigin,
		profileDigest,
		invitationID,
		role,
		expiresAt,
		tokenSecret,
	)
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	verifier, err := auth.ComputeEnrollmentVerifier(redemptionToken)
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	record := auth.EnrollmentInvitationRecord{
		Version:         1,
		InvitationID:    invitationID,
		DeploymentID:    profile.DeploymentID,
		ProfileDigest:   profileDigest,
		CanonicalOrigin: coordEndpoint.CanonicalOrigin,
		IntendedRole:    role,
		ExpiresAt:       expiresAt,
		VerifierSHA256:  verifier,
	}
	c.EnrollmentInvitations = append(c.EnrollmentInvitations, record)
	if err := c.Validate(); err != nil {
		c.EnrollmentInvitations = c.EnrollmentInvitations[:len(c.EnrollmentInvitations)-1]
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	wire := protocol.ServiceEnrollmentInvitationWire{
		DeploymentID:  profile.DeploymentID,
		ExpiresAt:     expiresAt,
		IntendedRole:  uint32(role),
		InvitationID:  invitationID,
		ProfileDigest: profileDigest,
		TokenSecret:   tokenSecret,
		Version:       1,
	}
	return wire, record, nil
}

// IssueBundleInvitation mints a complete ServerInvitationBundle (mac_server_invitation or client_server_invitation).
func (c *Config) IssueBundleInvitation(
	role uint64,
	ttl time.Duration,
	now time.Time,
) (protocol.ServerInvitationBundle, auth.EnrollmentInvitationRecord, error) {
	wire, record, err := c.IssueEnrollmentInvitation(role, ttl, now)
	if err != nil {
		return protocol.ServerInvitationBundle{}, auth.EnrollmentInvitationRecord{}, err
	}
	profile, _, err := c.ExportPublicProfile()
	if err != nil {
		return protocol.ServerInvitationBundle{}, auth.EnrollmentInvitationRecord{}, err
	}
	bundle, err := protocol.NewServerInvitationBundle(profile, wire)
	if err != nil {
		return protocol.ServerInvitationBundle{}, auth.EnrollmentInvitationRecord{}, err
	}
	return bundle, record, nil
}

// IssueHostBoundClientEnrollmentInvitation mints a single-use ClientRole enrollment invitation
// bound to an authenticated host device_id and 16-byte pairing_invitation_id.
func (c *Config) IssueHostBoundClientEnrollmentInvitation(
	issuedByHostID string,
	pairingInvitationID []byte,
	ttl time.Duration,
	now time.Time,
) (protocol.ServiceEnrollmentInvitationWire, auth.EnrollmentInvitationRecord, error) {
	if !protocol.IsHex64(issuedByHostID) {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, errors.New("issued_by_device_id must be a 64-character lowercase hex device ID")
	}
	if len(pairingInvitationID) != 16 {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, errors.New("pairing_invitation_id must be 16 bytes")
	}
	if ttl <= 0 || ttl > protocol.MaxInvitationLifetime {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, fmt.Errorf("invitation TTL must be > 0s and <= %s", protocol.MaxInvitationLifetime)
	}
	if now.IsZero() {
		now = time.Now()
	}
	profile, _, err := c.ExportPublicProfile()
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	profileDigest, err := profile.ProfileDigest()
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	coordEndpoint, err := protocol.ValidateCoordinatorEndpointURL(profile.CoordinatorURL)
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	c.PruneExpiredEnrollmentInvitations(now)
	if len(c.EnrollmentInvitations) >= auth.MaxStoredEnrollmentInvitations {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, fmt.Errorf("enrollment invitation capacity (%d) reached", auth.MaxStoredEnrollmentInvitations)
	}
	invitationID := make([]byte, 16)
	if _, err := rand.Read(invitationID); err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	tokenSecret := make([]byte, 32)
	if _, err := rand.Read(tokenSecret); err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	expiresAt := uint64(now.UTC().Add(ttl).Unix())
	redemptionToken, err := auth.DeriveEnrollmentRedemptionToken(
		1,
		profile.DeploymentID,
		coordEndpoint.CanonicalOrigin,
		profileDigest,
		invitationID,
		protocol.ClientRole,
		expiresAt,
		tokenSecret,
	)
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	verifier, err := auth.ComputeEnrollmentVerifier(redemptionToken)
	if err != nil {
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	record := auth.EnrollmentInvitationRecord{
		Version:             1,
		InvitationID:        invitationID,
		DeploymentID:        profile.DeploymentID,
		ProfileDigest:       profileDigest,
		CanonicalOrigin:     coordEndpoint.CanonicalOrigin,
		IntendedRole:        protocol.ClientRole,
		ExpiresAt:           expiresAt,
		VerifierSHA256:      verifier,
		IssuedByDeviceID:    issuedByHostID,
		PairingInvitationID: append([]byte(nil), pairingInvitationID...),
	}
	c.EnrollmentInvitations = append(c.EnrollmentInvitations, record)
	if err := c.Validate(); err != nil {
		c.EnrollmentInvitations = c.EnrollmentInvitations[:len(c.EnrollmentInvitations)-1]
		return protocol.ServiceEnrollmentInvitationWire{}, auth.EnrollmentInvitationRecord{}, err
	}
	wire := protocol.ServiceEnrollmentInvitationWire{
		DeploymentID:  profile.DeploymentID,
		ExpiresAt:     expiresAt,
		IntendedRole:  uint32(protocol.ClientRole),
		InvitationID:  invitationID,
		ProfileDigest: profileDigest,
		TokenSecret:   tokenSecret,
		Version:       1,
	}
	return wire, record, nil
}

// RevokeEnrollmentInvitation removes an invitation record by 32-char hex or base64 ID.
func (c *Config) RevokeEnrollmentInvitation(selector string) (auth.EnrollmentInvitationRecord, error) {
	invID, err := auth.ParseInvitationID(selector)
	if err != nil {
		return auth.EnrollmentInvitationRecord{}, err
	}
	targetHex := hex.EncodeToString(invID)
	for i, existing := range c.EnrollmentInvitations {
		if existing.IDHex() == targetHex {
			removed := existing
			c.EnrollmentInvitations = append(c.EnrollmentInvitations[:i], c.EnrollmentInvitations[i+1:]...)
			return removed, nil
		}
	}
	return auth.EnrollmentInvitationRecord{}, fmt.Errorf("enrollment invitation %s not found", targetHex)
}

// AddAllowedDevice appends a 32-byte Ed25519 public key and role to c.Devices.
func (c *Config) AddAllowedDevice(pubKey []byte, role uint64) (string, error) {
	return c.AddAllowedDeviceWithPQC(pubKey, nil, role)
}

// AddAllowedDeviceWithPQC appends a 32-byte Ed25519 public key, optional 1,952-byte ML-DSA-65 public key, and role to c.Devices.
func (c *Config) AddAllowedDeviceWithPQC(pubKey, pqcPubKey []byte, role uint64) (string, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key length")
	}
	if len(pqcPubKey) != 0 && !protocol.ValidMLDSA65PublicKey(pqcPubKey) {
		return "", errors.New("invalid ML-DSA-65 public key")
	}
	if role != protocol.HostRole && role != protocol.ClientRole {
		return "", errors.New("invalid device role")
	}
	candidate := auth.Device{
		PublicKey:    append([]byte(nil), pubKey...),
		PQCPublicKey: append([]byte(nil), pqcPubKey...),
		Role:         role,
	}
	id := candidate.ID()
	for _, existing := range c.Devices {
		if existing.ID() == id {
			if existing.Role == role {
				return "", fmt.Errorf("device %s is already allowlisted with role=%s", id, auth.FormatRole(role))
			}
			return "", fmt.Errorf("device %s is already allowlisted with conflicting role=%s", id, auth.FormatRole(existing.Role))
		}
	}
	if len(c.Devices) >= auth.MaxAllowedDevices {
		return "", fmt.Errorf("allowlist already at maximum capacity (%d devices)", auth.MaxAllowedDevices)
	}
	c.Devices = append(c.Devices, candidate)
	if err := c.Validate(); err != nil {
		c.Devices = c.Devices[:len(c.Devices)-1]
		return "", err
	}
	return id, nil
}

// RemoveAllowedDevice removes a device from c.Devices by 64-char hex device_id or public key.
func (c *Config) RemoveAllowedDevice(idOrKey string) (auth.Device, error) {
	targetID := strings.ToLower(strings.TrimSpace(idOrKey))
	if !protocol.IsHex64(targetID) {
		pubKey, err := auth.ParsePublicKey(idOrKey)
		if err != nil {
			return auth.Device{}, errors.New("specify a 64-character hex device_id or a valid 32-byte public key")
		}
		targetID = (auth.Device{PublicKey: pubKey}).ID()
	}
	for i, existing := range c.Devices {
		if existing.ID() == targetID {
			removed := existing
			c.Devices = append(c.Devices[:i], c.Devices[i+1:]...)
			return removed, nil
		}
	}
	return auth.Device{}, fmt.Errorf("device %s not found in allowlist", targetID)
}

// ValidateListenAddress validates a TCP/UDP bind address (<ip>:<port> or :<port>),
// supporting wildcard 0.0.0.0 / :: for Docker and NAT cloud VMs as well as explicit unicast IPs,
// while rejecting multicast and link-local addresses.
func ValidateListenAddress(address string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return "", 0, fmt.Errorf("listen address must be [<ip>]:<port>: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("listen port must be in 1..65535")
	}
	if host == "" {
		return "0.0.0.0", port, nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", 0, fmt.Errorf("listen address requires a literal IP or empty host, got %q", host)
	}
	unmapped := addr.Unmap()
	if unmapped.IsMulticast() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() {
		return "", 0, fmt.Errorf("listen address forbids multicast and link-local IPs: %s", unmapped)
	}
	return unmapped.String(), port, nil
}

// ValidateLoopbackAddress requires an explicit literal loopback IP (127.0.0.1 or ::1).
func ValidateLoopbackAddress(address string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return errors.New("invalid loopback port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("insecure loopback mode requires a literal loopback IP (127.0.0.1 or ::1)")
	}
	return nil
}

// ValidateSTUNListenAddress validates an optional UDP STUN bind address and ensures
// its port is distinct from the WSS coordinator listen port.
func ValidateSTUNListenAddress(stunAddr, wssListenAddr string) (string, error) {
	trimmed := strings.TrimSpace(stunAddr)
	if trimmed == "" {
		return "", nil
	}
	stunHost, stunPort, err := ValidateListenAddress(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid stun listen address: %w", err)
	}
	if wssListenAddr != "" {
		if wssHost, wssPort, werr := ValidateListenAddress(wssListenAddr); werr == nil {
			if stunPort == wssPort && (stunHost == wssHost || stunHost == "0.0.0.0" || wssHost == "0.0.0.0" || stunHost == "::" || wssHost == "::") {
				return "", errors.New("STUN UDP port must be distinct from coordinator WSS TCP port")
			}
		}
	}
	return trimmed, nil
}

// ValidateStartup validates the full coordinator startup contract without opening sockets.
func ValidateStartup(
	cfg Config,
	listenAddr string,
	stunAddr string,
	certFile string,
	keyFile string,
	allowInsecureLoopback bool,
	now time.Time,
) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if _, err := ValidateSTUNListenAddress(stunAddr, listenAddr); err != nil {
		return err
	}
	if allowInsecureLoopback {
		return ValidateLoopbackAddress(listenAddr)
	}
	if cfg.Deployment == nil {
		return errors.New("production TLS startup requires a deployment block in config (run 'monis-coordinator quickstart' first)")
	}
	if _, _, err := ValidateListenAddress(listenAddr); err != nil {
		return err
	}
	coordEndpoint, err := protocol.ValidateCoordinatorEndpointURL(cfg.Deployment.CoordinatorURL)
	if err != nil {
		return err
	}
	return ValidateTLSFilesForHost(certFile, keyFile, coordEndpoint.NormalizedHost, cfg.Deployment.PinnedCADER, now)
}

func roundTripValidateConfig(encoded []byte) error {
	_, err := LoadConfig(bytes.NewReader(encoded))
	return err
}
