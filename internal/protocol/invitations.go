package protocol

import (
	"encoding/json"
	"errors"
	"time"
)

const (
	// HostRole identifies a macOS host device on the Monis signaling wire.
	HostRole uint64 = 1
	// ClientRole identifies an iOS / iPadOS client device on the Monis signaling wire.
	ClientRole uint64 = 2

	// MaxMessageBytes is the hard WebSocket frame cap enforced on /v1/ws.
	MaxMessageBytes = 192 * 1024

	// DefaultInvitationTTL (9m50s) fits safely inside Monis's 600s client maximum
	// lifetime even when a cloud VM has up to 10s of NTP clock drift.
	DefaultInvitationTTL = 590 * time.Second

	// MaxInvitationLifetime is the hard upper bound accepted by Monis clients.
	MaxInvitationLifetime = 10 * time.Minute

	// KindMacServerInvitation is the compound JSON bundle kind for enrolling a Mac host.
	KindMacServerInvitation = "mac_server_invitation"
	// KindClientServerInvitation is the compound JSON bundle kind for enrolling an iPhone/iPad client.
	KindClientServerInvitation = "client_server_invitation"
)

// ServiceEnrollmentInvitationWire matches Swift's ServiceEnrollmentInvitation JSON wire schema.
// Field order is alphabetical so encoding/json emits sorted keys.
type ServiceEnrollmentInvitationWire struct {
	DeploymentID  string `json:"deployment_id"`
	ExpiresAt     uint64 `json:"expires_at"`
	IntendedRole  uint32 `json:"intended_role"`
	InvitationID  []byte `json:"invitation_id"`
	ProfileDigest string `json:"profile_digest"`
	TokenSecret   []byte `json:"token_secret"`
	Version       uint64 `json:"version"`
}

// ServerInvitationBundle combines the public service profile with a single-use
// role-bound enrollment invitation as a compact single-line connection code.
type ServerInvitationBundle struct {
	Version              uint64                          `json:"version"`
	Kind                 string                          `json:"kind"`
	ServiceProfile       PublicServiceProfile            `json:"service_profile"`
	EnrollmentInvitation ServiceEnrollmentInvitationWire `json:"enrollment_invitation"`
}

// NewServerInvitationBundle constructs and validates a role-matched ServerInvitationBundle.
func NewServerInvitationBundle(profile PublicServiceProfile, inv ServiceEnrollmentInvitationWire) (ServerInvitationBundle, error) {
	normalized, err := profile.Normalized()
	if err != nil {
		return ServerInvitationBundle{}, err
	}
	digest, err := normalized.ProfileDigest()
	if err != nil {
		return ServerInvitationBundle{}, err
	}
	if inv.Version != 1 || inv.DeploymentID != normalized.DeploymentID || inv.ProfileDigest != digest {
		return ServerInvitationBundle{}, errors.New("invitation does not match service profile digest or deployment_id")
	}
	if len(inv.InvitationID) != 16 || len(inv.TokenSecret) != 32 || inv.ExpiresAt == 0 {
		return ServerInvitationBundle{}, errors.New("invalid enrollment invitation wire fields")
	}
	var kind string
	switch uint64(inv.IntendedRole) {
	case HostRole:
		kind = KindMacServerInvitation
	case ClientRole:
		kind = KindClientServerInvitation
	default:
		return ServerInvitationBundle{}, errors.New("unsupported intended_role for server invitation bundle")
	}
	return ServerInvitationBundle{
		Version:              1,
		Kind:                 kind,
		ServiceProfile:       normalized,
		EnrollmentInvitation: inv,
	}, nil
}

// MarshalSingleLine serializes b as a compact single-line JSON string with no newlines.
func (b ServerInvitationBundle) MarshalSingleLine() (string, error) {
	validated, err := NewServerInvitationBundle(b.ServiceProfile, b.EnrollmentInvitation)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(validated)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
