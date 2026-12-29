package traefikoidc

import (
	"net/http/httptest"
	"testing"
	"time"
)

// The per-source limiter sweep evicts idle sources, bounding memory.
func TestR185_PerSourceLimiterSweepEvictsIdle(t *testing.T) {
	l := newPerSourceAuthLimiter(100)

	// Two sources, keyed by RemoteAddr.
	if !l.allow(httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("first request should be allowed")
	}
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.RemoteAddr = "9.9.9.9:1234"
	if !l.allow(r2) {
		t.Fatal("second source should be allowed")
	}

	l.mu.Lock()
	// Age both entries so the next sweep fires.
	now := time.Now()
	for _, e := range l.entries {
		e.lastSeen = now.Add(-15 * time.Minute)
	}
	l.lastSweep = now.Add(-2 * time.Minute)
	l.mu.Unlock()

	// Call sweep directly: allow() would re-register the source.
	l.mu.Lock()
	l.sweep(now.Add(1 * time.Minute)) // a "now" past the -15m entry ages
	left := len(l.entries)
	l.mu.Unlock()
	if left != 0 {
		t.Fatalf("sweep must evict idle entries; %d remain (potential unbounded memory growth)", left)
	}

	// A returning source starts fresh.
	r3 := httptest.NewRequest("GET", "/", nil)
	r3.RemoteAddr = "9.9.9.9:1234"
	_ = l.allow(r3)
	l.mu.Lock()
	hasNew := false
	for ip := range l.entries {
		if ip == "9.9.9.9" {
			hasNew = true
		}
	}
	l.mu.Unlock()
	if !hasNew {
		t.Fatal("a returning source must be re-registered after eviction")
	}
}
