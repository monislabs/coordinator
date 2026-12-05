package server

import (
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	maxWSConnsPerIP  = 16
	perIPConnRate    = 15
	perIPConnBurst   = 30
	perPeerMsgRate   = 50
	perPeerMsgBurst  = 120
	rateEntryIdleTTL = 10 * time.Minute
)

type tokenBucket struct {
	tokens float64
	rate   float64
	burst  float64
	last   time.Time
}

func newBucket(rate, burst int64, now time.Time) tokenBucket {
	return tokenBucket{
		tokens: float64(burst),
		rate:   float64(rate),
		burst:  float64(burst),
		last:   now,
	}
}

func (b *tokenBucket) take(n int, now time.Time) bool {
	if now.After(b.last) {
		b.tokens = math.Min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
		b.last = now
	}
	if float64(n) > b.tokens {
		return false
	}
	b.tokens -= float64(n)
	return true
}

func normalizeClientRateAddr(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() && !addr.IsLoopback() {
		if pfx, err := addr.Prefix(64); err == nil {
			return pfx.Addr().String() + "/64"
		}
	}
	return addr.String()
}

func clientRateKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	if remoteAddr, parseErr := netip.ParseAddr(host); parseErr == nil {
		return normalizeClientRateAddr(remoteAddr)
	}
	if host != "" {
		return host
	}
	return "unknown"
}
