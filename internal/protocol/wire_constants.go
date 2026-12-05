// Package protocol implements the Monis v1 signaling wire format, canonical binary
// framing, service profiles, and single-use enrollment invitation bundles.
package protocol

// Immutable Monis v1 wire-protocol identifiers and cryptographic domain-separation
// tags. Note: the "MacMirroring/.../v1" byte prefixes and "mac-mirroring-wan.v1"
// WebSocket subprotocol token are fixed v1 wire constants baked into shipped Monis 1.0
// macOS and iOS/iPadOS clients; changing any byte here breaks Ed25519 signature or
// SHA-256 profile-digest verification.
const (
	// WebSocketSubprotocol is negotiated via Sec-WebSocket-Protocol on GET /v1/ws.
	WebSocketSubprotocol = "mac-mirroring-wan.v1"

	// RegistrationDomainTag prefixes canonical challenge-response device registration inputs.
	RegistrationDomainTag = "MacMirroring/wan-registration/v1\x00"

	// EnrollmentRedemptionTokenTag is the HKDF-SHA256 info prefix used to derive
	// 32-byte enrollment redemption tokens from private invitation secrets.
	EnrollmentRedemptionTokenTag = "MacMirroring/enrollment-redemption-token/v1\x00"

	// EnrollmentVerifierTag prefixes SHA-256 one-way enrollment verifiers persisted in config.
	EnrollmentVerifierTag = "MacMirroring/enrollment-verifier/v1\x00"

	// EnrollmentSigningTag prefixes canonical enrollment redemption proofs and signatures.
	EnrollmentSigningTag = "MacMirroring/wan-enrollment/v1\x00"

	// HostInviteSigningTag prefixes canonical host-issued client invitation requests.
	HostInviteSigningTag = "MacMirroring/wan-host-invite-issue/v1\x00"

	// DeviceEnvelopeSignatureTag prefixes canonical end-to-end signed signaling envelopes.
	DeviceEnvelopeSignatureTag = "MacMirroring/device-signature/v1\x00"

	// PairedCredentialIDTag prefixes SHA-256 paired credential IDs (note: no trailing NUL in v1).
	PairedCredentialIDTag = "MacMirroring/paired-credential/v1"

	// ServiceProfileDigestTag prefixes canonical PublicServiceProfile SHA-256 digests.
	ServiceProfileDigestTag = "MacMirroring/service-profile/v1\x00"
)
