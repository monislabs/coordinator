package protocol

// Challenge is the one-use server nonce issued immediately upon WebSocket connection.
type Challenge struct {
	Version   uint64 `json:"version"`
	Audience  string `json:"audience"`
	Nonce     []byte `json:"nonce"`
	ExpiresAt int64  `json:"expires_at"`
}

// Registration authenticates an allowlisted hybrid ML-DSA-65 + Ed25519 device against a fresh Challenge.
type Registration struct {
	DeviceID     string `json:"device_id"`
	PublicKey    []byte `json:"public_key,omitempty"`
	PQCPublicKey []byte `json:"pqc_public_key,omitempty"`
	Role         uint64 `json:"role,omitempty"`
	OneShot      bool   `json:"one_shot,omitempty"`
	Signature    []byte `json:"signature"`
	PQCSignature []byte `json:"pqc_signature,omitempty"`
}

// RendezvousPublish carries an AEAD-sealed pairing payload indexed by a 32-hex rendezvous ID.
type RendezvousPublish struct {
	RendezvousID  string `json:"rendezvous_id"`
	SealedPayload []byte `json:"sealed_payload"`
	TTLSeconds    uint64 `json:"ttl_seconds"`
}

// EnrollmentRedemption redeems a single-use ServiceEnrollmentInvitation over WSS.
type EnrollmentRedemption struct {
	DeviceID            string `json:"device_id"`
	PublicKey           []byte `json:"public_key"`
	PQCPublicKey        []byte `json:"pqc_public_key,omitempty"`
	Role                uint64 `json:"role"`
	DeploymentID        string `json:"deployment_id"`
	ProfileDigest       string `json:"profile_digest"`
	CanonicalOrigin     string `json:"canonical_origin"`
	InvitationID        []byte `json:"invitation_id"`
	InvitationExpiresAt uint64 `json:"invitation_expires_at"`
	RedemptionToken     []byte `json:"redemption_token"`
	TokenProof          []byte `json:"token_proof"`
	Signature           []byte `json:"signature"`
	PQCSignature        []byte `json:"pqc_signature,omitempty"`
}

// HostEnrollmentInviteRequest allows an admitted host to mint a pairing-bound client invitation.
type HostEnrollmentInviteRequest struct {
	DeviceID            string `json:"device_id"`
	PublicKey           []byte `json:"public_key"`
	PQCPublicKey        []byte `json:"pqc_public_key,omitempty"`
	DeploymentID        string `json:"deployment_id"`
	ProfileDigest       string `json:"profile_digest"`
	CanonicalOrigin     string `json:"canonical_origin"`
	PairingInvitationID []byte `json:"pairing_invitation_id"`
	PairingExpiresAt    uint64 `json:"pairing_expires_at"`
	RequestedTTLSeconds uint64 `json:"requested_ttl_seconds"`
	Signature           []byte `json:"signature"`
	PQCSignature        []byte `json:"pqc_signature,omitempty"`
}

// Command is an inbound client-to-coordinator WebSocket JSON message.
type Command struct {
	Type         string                       `json:"type"`
	Registration *Registration                `json:"registration,omitempty"`
	Enrollment   *EnrollmentRedemption        `json:"enrollment,omitempty"`
	HostInvite   *HostEnrollmentInviteRequest `json:"host_invite,omitempty"`
	Rendezvous   *RendezvousPublish           `json:"rendezvous,omitempty"`
	RendezvousID string                       `json:"rendezvous_id,omitempty"`
	PeerID       string                       `json:"peer_id,omitempty"`
	RouteID      string                       `json:"route_id,omitempty"`
	Envelope     *Envelope                    `json:"envelope,omitempty"`
}

// Event is an outbound coordinator-to-client WebSocket JSON message.
type Event struct {
	Type                 string                           `json:"type"`
	Challenge            *Challenge                       `json:"challenge,omitempty"`
	DeviceID             string                           `json:"device_id,omitempty"`
	Role                 uint64                           `json:"role,omitempty"`
	DeploymentID         string                           `json:"deployment_id,omitempty"`
	EnrollmentInvitation *ServiceEnrollmentInvitationWire `json:"enrollment_invitation,omitempty"`
	RendezvousID         string                           `json:"rendezvous_id,omitempty"`
	SealedPayload        []byte                           `json:"sealed_payload,omitempty"`
	PeerID               string                           `json:"peer_id,omitempty"`
	Online               *bool                            `json:"online,omitempty"`
	RouteID              string                           `json:"route_id,omitempty"`
	Envelope             *Envelope                        `json:"envelope,omitempty"`
	ExpiresAt            int64                            `json:"expires_at,omitempty"`
	Code                 string                           `json:"code,omitempty"`
}

// ValidShape enforces field exclusivity and length bounds for every supported Command.Type.
func (c Command) ValidShape() bool {
	if len(c.PeerID) > 64 || len(c.RouteID) > 64 || len(c.RendezvousID) > 64 {
		return false
	}
	noRendezvous := c.Rendezvous == nil && c.RendezvousID == ""
	switch c.Type {
	case "register":
		return noRendezvous && c.Registration != nil && c.Enrollment == nil && c.HostInvite == nil &&
			c.Envelope == nil && c.PeerID == "" && c.RouteID == "" && len(c.Registration.DeviceID) == 64
	case "enroll":
		return noRendezvous && c.Enrollment != nil && c.Registration == nil && c.HostInvite == nil &&
			c.Envelope == nil && c.PeerID == "" && c.RouteID == ""
	case "issue_enrollment_invite", "issue_client_invitation":
		return noRendezvous && c.HostInvite != nil && c.Registration == nil && c.Enrollment == nil &&
			c.Envelope == nil && c.PeerID == "" && c.RouteID == ""
	case "publish_rendezvous":
		return c.Rendezvous != nil && c.RendezvousID == "" && c.Registration == nil && c.Enrollment == nil &&
			c.HostInvite == nil && c.Envelope == nil && c.PeerID == "" && c.RouteID == "" &&
			len(c.Rendezvous.RendezvousID) == 32 && len(c.Rendezvous.SealedPayload) >= 48 &&
			len(c.Rendezvous.SealedPayload) <= 1024 && c.Rendezvous.TTLSeconds >= 10 && c.Rendezvous.TTLSeconds <= 300
	case "withdraw_rendezvous", "lookup_rendezvous", "resolve_rendezvous":
		return c.Rendezvous == nil && len(c.RendezvousID) == 32 && c.Registration == nil && c.Enrollment == nil &&
			c.HostInvite == nil && c.Envelope == nil && c.PeerID == "" && c.RouteID == ""
	case "lookup":
		return noRendezvous && c.Registration == nil && c.Enrollment == nil && c.HostInvite == nil &&
			c.Envelope == nil && len(c.PeerID) == 64 && c.RouteID == ""
	case "open":
		return noRendezvous && c.Registration == nil && c.Enrollment == nil && c.HostInvite == nil &&
			c.Envelope != nil && len(c.PeerID) == 64 && c.RouteID == ""
	case "relay":
		return noRendezvous && c.Registration == nil && c.Enrollment == nil && c.HostInvite == nil &&
			c.Envelope != nil && c.PeerID == "" && len(c.RouteID) == 64
	case "end":
		return noRendezvous && c.Registration == nil && c.Enrollment == nil && c.HostInvite == nil &&
			c.Envelope == nil && c.PeerID == "" && len(c.RouteID) == 64
	default:
		return false
	}
}
