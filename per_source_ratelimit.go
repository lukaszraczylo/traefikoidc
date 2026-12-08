package traefikoidc

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// perSourceAuthEntry is one source's throttling state, retained briefly
// after last use then evicted so distinct RemoteAddr values seen over time
// can't grow the map unboundedly.
type perSourceAuthEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// perSourceAuthLimiter rate-limits OIDC authentication events per client
// source (external IP). Internal (private / loopback / link-local /
// unspecified) sources are trusted and never throttled, so a reverse
// proxy or in-cluster caller is unbounded while a single external host
// roughly generating many authorize callbacks or login initiations can't
// degrade the shared token-origin token bucket for every user (R185).
type perSourceAuthLimiter struct {
	proxies   *trustedProxySet
	mu        sync.Mutex
	limit     rate.Limit
	burst     int
	entries   map[string]*perSourceAuthEntry
	lastSweep time.Time
}

func newPerSourceAuthLimiter(perMinute int) *perSourceAuthLimiter {
	if perMinute <= 0 {
		return nil // disabled
	}
	return &perSourceAuthLimiter{
		limit:     rate.Limit(float64(perMinute) / 60.0),
		burst:     perMinute,
		entries:   make(map[string]*perSourceAuthEntry),
		lastSweep: time.Now(),
	}
}

// withTrustedProxies sets the proxies whose X-Forwarded-For is honored. A
// nil limiter stays nil (disabled).
func (l *perSourceAuthLimiter) withTrustedProxies(proxies *trustedProxySet) *perSourceAuthLimiter {
	if l != nil {
		l.proxies = proxies
	}
	return l
}

// allow reports whether the request's source may proceed (true = allowed).
func (l *perSourceAuthLimiter) allow(req *http.Request) bool {
	ip, isProxy := resolveClientSource(req, l.proxies)
	if ip == "" {
		return true // cannot determine source; do not block
	}
	if l.proxies == nil && isInternalSource(ip) {
		// Without configured proxies an internal source (loopback / RFC
		// 1918 / ULA / link-local / unspecified) is assumed to be a reverse
		// proxy or in-cluster caller and is never throttled.
		return true
	}
	if isProxy {
		// A trusted proxy that forwarded no client hop speaks for itself
		// (health checks); throttling it would throttle every client.
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) >= time.Minute {
		l.sweep(now)
	}
	key := limiterKey(ip)
	e := l.entries[key]
	if e == nil {
		e = &perSourceAuthEntry{limiter: rate.NewLimiter(l.limit, l.burst)}
		l.entries[key] = e
	}
	e.lastSeen = now
	return e.limiter.Allow()
}

// sweep evicts entries idle for over 10 minutes to bound memory.
func (l *perSourceAuthLimiter) sweep(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.lastSeen) > 10*time.Minute {
			delete(l.entries, k)
		}
	}
	l.lastSweep = now
}

// sourceIP returns the client source IP from RemoteAddr only, matching
// clientIPForBearer (bearer_auth.go). RemoteAddr is the TCP peer address
// net/http records itself, so a client cannot forge it; X-Forwarded-For is
// attacker-controlled and must never be trusted here (FIX-11) - honoring it
// let an external attacker spoof a loopback/private address to be classified
// internal by isInternalSource and skip PerSourceLoginRateLimit entirely, or
// rotate it to spoof a victim's key or grow the entries map. Returns "" if
// RemoteAddr is not parseable.
func sourceIP(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.RemoteAddr != "" {
		host, _, err := net.SplitHostPort(req.RemoteAddr)
		if err != nil {
			host = req.RemoteAddr
		}
		if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
			return ip.String()
		}
	}
	return ""
}

// isInternalSource reports whether ip is loopback, private (RFC 1918 /
// ULA), link-local, or unspecified — i.e. a trusted in-cluster source.
func isInternalSource(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	return p.IsLoopback() || p.IsPrivate() || p.IsLinkLocalUnicast() ||
		p.IsLinkLocalMulticast() || p.IsUnspecified()
}

// ipv6PrefixBits is the IPv6 prefix that shares one bucket: a host holds a
// whole /64, so per-address keys would give it 2^64 buckets.
const ipv6PrefixBits = 64

// limiterKey maps a source IP to its bucket key (IPv6 collapses to its /64).
func limiterKey(ip string) string {
	return prefixKey(ip, ipv6PrefixBits)
}

// prefixKey keys an IPv4 address by itself and an IPv6 address by its
// v6Bits prefix. A value that does not parse is its own key.
func prefixKey(ip string, v6Bits int) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ip
	}
	if p.To4() != nil {
		return p.String()
	}
	mask := net.CIDRMask(v6Bits, 128)
	return (&net.IPNet{IP: p.Mask(mask), Mask: mask}).String()
}
