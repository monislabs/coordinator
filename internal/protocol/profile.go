package protocol

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// DeploymentKindSelfHosted is the immutable deployment kind for self-hosted coordinators.
const DeploymentKindSelfHosted = "self_hosted"

// PublicServiceProfile matches Monis's ConnectionServiceProfile wire schema byte-for-byte.
// Fields are ordered alphabetically so encoding/json emits deterministic sorted keys.
type PublicServiceProfile struct {
	AllowedRelayHosts []string `json:"allowed_relay_hosts"`
	Audience          string   `json:"audience"`
	CoordinatorURL    string   `json:"coordinator_url"`
	DeploymentID      string   `json:"deployment_id"`
	DisplayName       string   `json:"display_name"`
	Kind              string   `json:"kind"`
	PinnedCADER       string   `json:"pinned_ca_der,omitempty"`
	Version           uint64   `json:"version"`
}

// ValidatePinnedCADER decodes and validates a base64-encoded X.509 CA DER certificate.
func ValidatePinnedCADER(b64 string) ([]byte, *x509.Certificate, error) {
	if b64 == "" {
		return nil, nil, errors.New("empty pinned_ca_der")
	}
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(der) == 0 || len(der) > 4096 || base64.StdEncoding.EncodeToString(der) != b64 {
		return nil, nil, errors.New("invalid pinned_ca_der")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, errors.New("invalid pinned_ca_der certificate")
	}
	if !cert.IsCA {
		return nil, nil, errors.New("pinned_ca_der certificate must have IsCA=true")
	}
	return der, cert, nil
}

// Normalized returns a copy with canonical URLs and a non-nil AllowedRelayHosts slice
// so JSON serialization always emits [] rather than null.
func (p PublicServiceProfile) Normalized() (PublicServiceProfile, error) {
	if p.Version != 1 {
		return PublicServiceProfile{}, errors.New("unsupported service profile version")
	}
	trimmedID := strings.TrimSpace(p.DeploymentID)
	if trimmedID != p.DeploymentID || !IsValidDeploymentID(trimmedID) {
		return PublicServiceProfile{}, errors.New("invalid service profile deployment_id")
	}
	if p.Kind != DeploymentKindSelfHosted {
		return PublicServiceProfile{}, errors.New("service profile kind must be \"self_hosted\"")
	}
	trimmedName := strings.TrimSpace(p.DisplayName)
	if trimmedName == "" || len(trimmedName) > 80 || strings.ContainsAny(p.DisplayName, "\x00\r\n") {
		return PublicServiceProfile{}, errors.New("invalid service profile display_name")
	}
	if len(p.Audience) < 3 || len(p.Audience) > 128 || strings.ContainsAny(p.Audience, "\x00\r\n \t") {
		return PublicServiceProfile{}, errors.New("invalid service profile audience")
	}
	coordEndpoint, err := ValidateCoordinatorEndpointURL(p.CoordinatorURL)
	if err != nil {
		return PublicServiceProfile{}, err
	}
	if len(p.AllowedRelayHosts) > 8 {
		return PublicServiceProfile{}, errors.New("allowed_relay_hosts exceeds 8 entries")
	}
	relays := make([]string, 0, len(p.AllowedRelayHosts))
	seen := make(map[string]bool, len(p.AllowedRelayHosts))
	for _, rawRelay := range p.AllowedRelayHosts {
		parsed, err := ParseAndCanonicalizeRelayURI(rawRelay)
		if err != nil {
			return PublicServiceProfile{}, err
		}
		if !seen[parsed.CanonicalURI] {
			seen[parsed.CanonicalURI] = true
			relays = append(relays, parsed.CanonicalURI)
		}
	}
	if p.PinnedCADER != "" {
		if _, _, err := ValidatePinnedCADER(p.PinnedCADER); err != nil {
			return PublicServiceProfile{}, err
		}
	}
	return PublicServiceProfile{
		AllowedRelayHosts: relays,
		Audience:          p.Audience,
		CoordinatorURL:    coordEndpoint.CanonicalURL,
		DeploymentID:      trimmedID,
		DisplayName:       trimmedName,
		Kind:              DeploymentKindSelfHosted,
		PinnedCADER:       p.PinnedCADER,
		Version:           1,
	}, nil
}

// ProfileDigest computes the canonical SHA-256 hex digest of p, binding deployment_id,
// kind, canonical coordinator origin/path, audience, allowed relay endpoints, and
// optional pinned_ca_der X.509 CA DER bytes.
func (p PublicServiceProfile) ProfileDigest() (string, error) {
	if _, err := p.Normalized(); err != nil {
		return "", err
	}
	coordEndpoint, err := ValidateCoordinatorEndpointURL(p.CoordinatorURL)
	if err != nil {
		return "", err
	}
	b := NewCanonical(ServiceProfileDigestTag)
	b.Number(p.Version)
	b.Text(p.DeploymentID)
	b.Text(p.Kind)
	b.Text(coordEndpoint.CanonicalOrigin)
	b.Text("/v1/ws")
	b.Text(p.Audience)
	b.Number(uint64(len(p.AllowedRelayHosts)))
	for _, r := range p.AllowedRelayHosts {
		parsed, err := ParseAndCanonicalizeRelayURI(r)
		if err != nil {
			return "", err
		}
		b.Text(parsed.CanonicalURI)
	}
	if p.PinnedCADER != "" {
		der, err := base64.StdEncoding.DecodeString(p.PinnedCADER)
		if err != nil || len(der) == 0 || len(der) > 4096 {
			return "", errors.New("invalid pinned_ca_der")
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return "", errors.New("invalid pinned_ca_der certificate")
		}
		b.Blob(der)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
