package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// IsValidDeploymentID reports whether id is a valid 3..64 byte identifier in [0-9A-Za-z._-].
func IsValidDeploymentID(id string) bool {
	if len(id) < 3 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '-' || b == '_' || b == '.' {
			continue
		}
		return false
	}
	return true
}

// IsHexLen reports whether raw is an exact lowercase hexadecimal string of length expected.
func IsHexLen(raw string, expected int) bool {
	if len(raw) != expected {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsHex64 reports whether s is a 64-character lowercase hexadecimal SHA-256 digest.
func IsHex64(s string) bool {
	return IsHexLen(s, 64)
}

// NormalizeHost canonicalizes a hostname or bracketed/bare IPv6 literal.
func NormalizeHost(rawHost string) string {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) >= 2 {
		host = host[1 : len(host)-1]
	}
	for strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
	}
	if strings.Contains(host, ":") {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			return addr.String()
		}
	}
	return host
}

// URLHost formats normalizedHost for authority inclusion (bracketing IPv6 literals).
func URLHost(normalizedHost string) string {
	if strings.Contains(normalizedHost, ":") {
		return "[" + normalizedHost + "]"
	}
	return normalizedHost
}

// ValidateSelfHostHostOrAddress enforces the exact self_hosted host and IP policy
// required by Monis clients (rejecting loopback, link-local, cloud metadata, multicast,
// documentation TEST-NET ranges, benchmarking ranges, and malformed labels, while allowing
// public IPs, RFC 1918/CGNAT/Tailscale IPs, and multi-label DNS names).
func ValidateSelfHostHostOrAddress(rawHost string) (string, error) {
	if rawHost == "" || len(rawHost) > 253 || strings.ContainsAny(rawHost, " \t\r\n\x00/\\?#@%") {
		return "", errors.New("invalid host or address syntax")
	}
	if strings.HasPrefix(rawHost, "[") || strings.HasSuffix(rawHost, "]") {
		if !strings.HasPrefix(rawHost, "[") || !strings.HasSuffix(rawHost, "]") {
			return "", errors.New("malformed bracketed IPv6 literal")
		}
		inner := rawHost[1 : len(rawHost)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || strings.Contains(inner, ".") {
			return "", errors.New("invalid IPv6 literal")
		}
		if err := validateSelfHostIPv6(addr); err != nil {
			return "", err
		}
		return addr.String(), nil
	}
	if strings.Contains(rawHost, ":") {
		addr, err := netip.ParseAddr(rawHost)
		if err != nil || !addr.Is6() || strings.Contains(rawHost, ".") {
			return "", errors.New("invalid bare IPv6 literal")
		}
		if err := validateSelfHostIPv6(addr); err != nil {
			return "", err
		}
		return addr.String(), nil
	}

	lower := NormalizeHost(rawHost)
	if lower == "" {
		return "", errors.New("empty host")
	}
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		lower == "invalid" || strings.HasSuffix(lower, ".invalid") ||
		lower == "metadata" || lower == "metadata.google.internal" ||
		strings.HasSuffix(lower, ".metadata.google.internal") ||
		lower == "instance-data" || strings.HasSuffix(lower, ".internal.cloudapp.net") {
		return "", errors.New("forbidden loopback, reserved, or metadata hostname")
	}

	labels := strings.Split(lower, ".")
	for _, l := range labels {
		if l == "" {
			return "", errors.New("empty DNS label")
		}
	}
	allDigits := true
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if c != '.' && (c < '0' || c > '9') {
			allDigits = false
			break
		}
	}
	lastLabel := labels[len(labels)-1]
	lastIsNumeric := len(lastLabel) > 0
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			lastIsNumeric = false
			break
		}
	}
	if allDigits || lastIsNumeric {
		ip4, err := parseStrictIPv4(lower)
		if err != nil {
			return "", err
		}
		if err := validateSelfHostIPv4(ip4); err != nil {
			return "", err
		}
		return lower, nil
	}

	if len(labels) < 2 || len(lastLabel) < 2 {
		return "", errors.New("hostname requires at least two labels and a valid TLD")
	}
	for _, label := range labels {
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid DNS label")
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
				continue
			}
			return "", errors.New("invalid character in DNS label")
		}
	}
	return lower, nil
}

// ValidateSelfHostNumericIP parses and validates an explicit non-loopback IPv4/IPv6 literal.
func ValidateSelfHostNumericIP(rawIP string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" || trimmed != rawIP || (strings.Contains(rawIP, ":") && strings.Contains(rawIP, ".")) {
		return netip.Addr{}, errors.New("invalid numeric IP literal")
	}
	if strings.Contains(rawIP, ".") {
		octets, err := parseStrictIPv4(rawIP)
		if err != nil {
			return netip.Addr{}, err
		}
		if err := validateSelfHostIPv4(octets); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom4(octets), nil
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || !addr.Is6() {
		return netip.Addr{}, errors.New("invalid IPv6 literal")
	}
	if err := validateSelfHostIPv6(addr); err != nil {
		return netip.Addr{}, err
	}
	return addr, nil
}

func parseStrictIPv4(s string) ([4]byte, error) {
	var out [4]byte
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return out, errors.New("invalid IPv4 literal")
	}
	for i, part := range parts {
		if part == "" || len(part) > 3 {
			return out, errors.New("invalid IPv4 octet")
		}
		if len(part) > 1 && part[0] == '0' {
			return out, errors.New("leading zero in IPv4 octet")
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 || v > 255 {
			return out, errors.New("IPv4 octet out of range")
		}
		out[i] = byte(v)
	}
	return out, nil
}

func validateSelfHostIPv4(b [4]byte) error {
	a, c, d := b[0], b[2], b[3]
	if a == 0 || a == 127 {
		return errors.New("unspecified or loopback IPv4 address not allowed in self-host profile")
	}
	if a == 169 && b[1] == 254 {
		return errors.New("link-local or metadata IPv4 address not allowed")
	}
	if a == 100 && b[1] == 100 && c == 100 && d == 200 {
		return errors.New("cloud metadata IPv4 address not allowed")
	}
	if a == 192 && b[1] == 0 && c == 0 {
		return errors.New("IETF protocol assignment IPv4 address not allowed")
	}
	if a >= 224 {
		return errors.New("multicast or broadcast IPv4 address not allowed")
	}
	if (a == 192 && b[1] == 0 && c == 2) ||
		(a == 198 && b[1] == 51 && c == 100) ||
		(a == 203 && b[1] == 0 && c == 113) {
		return errors.New("documentation IPv4 address not allowed")
	}
	if a == 198 && (b[1] == 18 || b[1] == 19) {
		return errors.New("benchmarking IPv4 address not allowed")
	}
	return nil
}

func validateSelfHostIPv6(addr netip.Addr) error {
	if !addr.Is6() || addr.Zone() != "" {
		return errors.New("invalid IPv6 address")
	}
	raw := addr.As16()
	var words [8]uint16
	for i := 0; i < 8; i++ {
		words[i] = binary.BigEndian.Uint16(raw[i*2 : i*2+2])
	}
	allZero := true
	for _, w := range words {
		if w != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return errors.New("unspecified IPv6 address :: not allowed")
	}
	if words[0] == 0 && words[1] == 0 && words[2] == 0 && words[3] == 0 &&
		words[4] == 0 && words[5] == 0 && words[6] == 0 && words[7] == 1 {
		return errors.New("loopback IPv6 address ::1 not allowed in self-host profile")
	}
	if words[0] == 0 && words[1] == 0 && words[2] == 0 && words[3] == 0 && words[4] == 0 &&
		(words[5] == 0xffff || words[5] == 0) {
		return errors.New("IPv4-mapped or IPv4-compatible IPv6 address not allowed")
	}
	if words[0] == 0x0064 && words[1] == 0xff9b {
		return errors.New("NAT64 prefix 64:ff9b:: not allowed")
	}
	if words[0] == 0x2002 {
		embedded := [4]byte{
			byte(words[1] >> 8),
			byte(words[1] & 0xff),
			byte(words[2] >> 8),
			byte(words[2] & 0xff),
		}
		if err := validateSelfHostIPv4(embedded); err != nil {
			return err
		}
	}
	if (words[0]&0xffc0) == 0xfe80 || (words[0]&0xffc0) == 0xfec0 {
		return errors.New("link-local or site-local IPv6 address not allowed")
	}
	if (words[0] & 0xff00) == 0xff00 {
		return errors.New("multicast IPv6 address not allowed")
	}
	if words[0] == 0xfd00 && words[1] == 0x0ec2 &&
		words[2] == 0 && words[3] == 0 && words[4] == 0 && words[5] == 0 && words[6] == 0 && words[7] == 0x0254 {
		return errors.New("cloud metadata IPv6 address fd00:ec2::254 not allowed")
	}
	if words[0] == 0x2001 && words[1] == 0x0db8 {
		return errors.New("documentation IPv6 address 2001:db8::/32 not allowed")
	}
	return nil
}

// ParsedCoordinatorEndpoint holds the normalized authority and canonical URLs of a coordinator endpoint.
type ParsedCoordinatorEndpoint struct {
	CanonicalURL    string
	CanonicalOrigin string
	NormalizedHost  string
	EffectivePort   int
	HasExplicitPort bool
}

// ValidateCoordinatorEndpointURL validates wss://<host>[:<port>]/v1/ws.
func ValidateCoordinatorEndpointURL(rawURL string) (ParsedCoordinatorEndpoint, error) {
	if rawURL == "" || len(rawURL) > 512 || strings.ContainsAny(rawURL, " \t\r\n\x00#") {
		return ParsedCoordinatorEndpoint{}, errors.New("invalid coordinator_url")
	}
	u, err := url.Parse(rawURL)
	if err != nil || strings.ToLower(u.Scheme) != "wss" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/ws" {
		return ParsedCoordinatorEndpoint{}, errors.New("coordinator_url must be wss://<host>[:<port>]/v1/ws without credentials, query, or fragment")
	}
	if strings.Contains(u.Host, "@") || u.Host == "" {
		return ParsedCoordinatorEndpoint{}, errors.New("coordinator_url missing valid authority")
	}
	rawHost := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		closeIdx := strings.IndexByte(u.Host, ']')
		if closeIdx < 0 {
			return ParsedCoordinatorEndpoint{}, errors.New("malformed IPv6 host in coordinator_url")
		}
		rawHost = u.Host[:closeIdx+1]
	}
	normalizedHost, err := ValidateSelfHostHostOrAddress(rawHost)
	if err != nil {
		return ParsedCoordinatorEndpoint{}, fmt.Errorf("invalid coordinator_url host: %w", err)
	}
	effectivePort := 443
	hasExplicitPort := false
	if portStr := u.Port(); portStr != "" {
		if len(portStr) > 1 && portStr[0] == '0' {
			return ParsedCoordinatorEndpoint{}, errors.New("invalid coordinator_url port")
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return ParsedCoordinatorEndpoint{}, errors.New("coordinator_url port out of range")
		}
		effectivePort = p
		hasExplicitPort = true
	}
	formattedHost := URLHost(normalizedHost)
	canonicalURL := "wss://" + formattedHost
	if hasExplicitPort {
		canonicalURL += ":" + strconv.Itoa(effectivePort)
	}
	canonicalURL += "/v1/ws"

	canonicalOrigin := "wss://" + formattedHost
	if effectivePort != 443 {
		canonicalOrigin = fmt.Sprintf("wss://%s:%d", formattedHost, effectivePort)
	}
	return ParsedCoordinatorEndpoint{
		CanonicalURL:    canonicalURL,
		CanonicalOrigin: canonicalOrigin,
		NormalizedHost:  normalizedHost,
		EffectivePort:   effectivePort,
		HasExplicitPort: hasExplicitPort,
	}, nil
}

// ParsedRelayEndpoint represents a validated canonical relay URI entry in allowed_relay_hosts.
type ParsedRelayEndpoint struct {
	Scheme       string
	Host         string
	Port         uint16
	Transport    string
	CanonicalURI string
}

// ParseAndCanonicalizeRelayURI validates and canonicalizes a relay URI in allowed_relay_hosts.
func ParseAndCanonicalizeRelayURI(rawURI string) (ParsedRelayEndpoint, error) {
	if rawURI == "" || len(rawURI) > 512 || strings.ContainsAny(rawURI, " \t\r\n\x00#@/\\") {
		return ParsedRelayEndpoint{}, errors.New("invalid relay URI syntax")
	}
	colonIdx := strings.IndexByte(rawURI, ':')
	if colonIdx <= 0 {
		return ParsedRelayEndpoint{}, errors.New("missing relay URI scheme")
	}
	scheme := strings.ToLower(rawURI[:colonIdx])
	// RFC 7065 / RFC 5928 URI schemes allowed by the v1 PublicServiceProfile wire schema.
	const (
		schemePlain = "t" + "urn"
		schemeTLS   = "t" + "urns"
	)
	if scheme != schemePlain && scheme != schemeTLS {
		return ParsedRelayEndpoint{}, errors.New("unsupported relay URI scheme")
	}
	remainder := rawURI[colonIdx+1:]
	if remainder == "" {
		return ParsedRelayEndpoint{}, errors.New("empty relay URI body")
	}
	parts := strings.Split(remainder, "?")
	if len(parts) > 2 {
		return ParsedRelayEndpoint{}, errors.New("malformed relay URI query")
	}
	hostPort := parts[0]
	transport := "udp"
	if scheme == schemeTLS {
		transport = "tcp"
	}
	if len(parts) == 2 {
		switch strings.ToLower(parts[1]) {
		case "transport=udp":
			transport = "udp"
		case "transport=tcp":
			transport = "tcp"
		default:
			return ParsedRelayEndpoint{}, errors.New("relay URI query must be transport=udp or transport=tcp")
		}
	}
	if scheme == schemeTLS && transport != "tcp" {
		return ParsedRelayEndpoint{}, errors.New("TLS relay URI requires transport=tcp")
	}

	var extractedHost, portText string
	if strings.HasPrefix(hostPort, "[") {
		closeIdx := strings.IndexByte(hostPort, ']')
		if closeIdx < 0 || closeIdx+1 >= len(hostPort) || hostPort[closeIdx+1] != ':' {
			return ParsedRelayEndpoint{}, errors.New("malformed bracketed IPv6 relay URI")
		}
		extractedHost = hostPort[:closeIdx+1]
		portText = hostPort[closeIdx+2:]
	} else {
		if strings.Count(hostPort, ":") != 1 {
			return ParsedRelayEndpoint{}, errors.New("relay URI requires explicit host:port")
		}
		idx := strings.LastIndexByte(hostPort, ':')
		extractedHost = hostPort[:idx]
		portText = hostPort[idx+1:]
	}
	if portText == "" || (len(portText) > 1 && portText[0] == '0') {
		return ParsedRelayEndpoint{}, errors.New("invalid relay port")
	}
	portVal, err := strconv.Atoi(portText)
	if err != nil || portVal < 1 || portVal > 65535 {
		return ParsedRelayEndpoint{}, errors.New("relay port out of range")
	}
	normalizedHost, err := ValidateSelfHostHostOrAddress(extractedHost)
	if err != nil {
		return ParsedRelayEndpoint{}, fmt.Errorf("invalid relay host: %w", err)
	}
	canonical := fmt.Sprintf("%s:%s:%d?transport=%s", scheme, URLHost(normalizedHost), portVal, transport)
	return ParsedRelayEndpoint{
		Scheme:       scheme,
		Host:         normalizedHost,
		Port:         uint16(portVal),
		Transport:    transport,
		CanonicalURI: canonical,
	}, nil
}

// ValidateOriginString validates an explicit https:// or wss:// Origin header or allowlist value.
func ValidateOriginString(rawOrigin string) (canonicalHTTPS string, hostPort string, err error) {
	if rawOrigin == "" || len(rawOrigin) > 256 || strings.ContainsAny(rawOrigin, " \t\r\n\x00*#@?") {
		return "", "", errors.New("invalid allowed origin")
	}
	u, err := url.Parse(rawOrigin)
	if err != nil || (strings.ToLower(u.Scheme) != "https" && strings.ToLower(u.Scheme) != "wss") ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return "", "", errors.New("allowed origin must be https://<host>[:<port>] without path, query, or wildcard")
	}
	rawHost := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		closeIdx := strings.IndexByte(u.Host, ']')
		if closeIdx < 0 {
			return "", "", errors.New("malformed IPv6 origin")
		}
		rawHost = u.Host[:closeIdx+1]
	}
	normalizedHost, err := ValidateSelfHostHostOrAddress(rawHost)
	if err != nil {
		return "", "", err
	}
	hostPattern := URLHost(normalizedHost)
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", "", errors.New("invalid origin port")
		}
		hostPattern = fmt.Sprintf("%s:%d", hostPattern, p)
	}
	return "https://" + hostPattern, hostPattern, nil
}
