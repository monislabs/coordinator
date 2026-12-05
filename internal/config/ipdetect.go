package config

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/monislabs/coordinator/internal/protocol"
)

// DefaultPublicIPEndpoints lists HTTPS echo endpoints queried by DetectPublicIPv4
// when --host is omitted in quickstart.
var DefaultPublicIPEndpoints = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
}

// DetectPublicIPv4 queries HTTPS IP echo endpoints (3s timeout each) and returns
// the first verified globally routable public IPv4 address.
func DetectPublicIPv4(ctx context.Context, endpoints []string) (string, error) {
	if len(endpoints) == 0 {
		endpoints = DefaultPublicIPEndpoints
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
	}
	var lastErr error
	for _, endpoint := range endpoints {
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "monis-coordinator/1.0")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s returned HTTP %d", endpoint, resp.StatusCode)
			continue
		}
		candidate := strings.TrimSpace(string(body))
		addr, parseErr := netip.ParseAddr(candidate)
		if parseErr != nil || !addr.Is4() {
			lastErr = fmt.Errorf("%s returned non-IPv4 response %q", endpoint, candidate)
			continue
		}
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			lastErr = fmt.Errorf("%s returned non-public IPv4 %s", endpoint, addr)
			continue
		}
		normalized, valErr := protocol.ValidateSelfHostHostOrAddress(addr.String())
		if valErr != nil {
			lastErr = valErr
			continue
		}
		return normalized, nil
	}
	if lastErr != nil {
		return "", fmt.Errorf("could not auto-detect a public IPv4 address (%v); pass --host <public-ip-or-domain> explicitly", lastErr)
	}
	return "", errors.New("could not auto-detect a public IPv4 address; pass --host <public-ip-or-domain> explicitly")
}
