package traefikoidc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const fairnessIssuer = "https://idp.example.com"

func newFairnessOIDC(t *testing.T, proxies []string) *TraefikOidc {
	t.Helper()
	cache := &CacheInterfaceWrapper{cache: NewUniversalCache(UniversalCacheConfig{
		Type:             CacheTypeSession,
		MaxSize:          20000,
		DefaultTTL:       sessionInvalidationTTL,
		Logger:           NewLogger("error"),
		SkipAutoCleanup:  true,
		MonotonicMarkers: true,
	})}
	t.Cleanup(func() { _ = cache.cache.Close() })
	set, err := parseTrustedProxies(proxies)
	if err != nil {
		t.Fatalf("parseTrustedProxies: %v", err)
	}
	return &TraefikOidc{
		logger:                   NewLogger("error"),
		enableFrontchannelLogout: true,
		sessionInvalidationCache: cache,
		issuerURL:                fairnessIssuer,
		trustedProxies:           set,
	}
}

// frontchannelGET sends a cookie-less front-channel logout and returns the
// status: 200, or 503 over a quota.
func frontchannelGET(t *testing.T, oidc *TraefikOidc, sid, remote, xff string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/fc?iss="+fairnessIssuer+"&sid="+sid, nil)
	req.RemoteAddr = remote
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rw := httptest.NewRecorder()
	oidc.handleFrontchannelLogout(rw, req)
	if rw.Code != http.StatusOK && rw.Code != http.StatusServiceUnavailable {
		t.Fatalf("sid %s: status %d", sid, rw.Code)
	}
	return rw.Code
}

// mustLogOut is a victim's logout, which no quota may refuse.
func mustLogOut(t *testing.T, oidc *TraefikOidc, sid, remote, xff string) {
	t.Helper()
	if code := frontchannelGET(t, oidc, sid, remote, xff); code != http.StatusOK {
		t.Fatalf("victim logout %s: status %d, want 200", sid, code)
	}
}

func heldSIDs(oidc *TraefikOidc, prefix string, n int) int {
	held := 0
	for i := 0; i < n; i++ {
		if _, ok := oidc.sessionInvalidationCache.Get(oidc.buildSessionInvalidationKey("sid", fmt.Sprintf("%s-%d", prefix, i))); ok {
			held++
		}
	}
	return held
}

func TestFrontchannelLogout_FloodCannotResurrectVictimSession(t *testing.T) {
	const floods = 5000
	tests := []struct {
		name    string
		proxies []string
		victim  func(*TraefikOidc)
		flood   func(*TraefikOidc, int)
	}{
		{
			name:    "single flooding address",
			proxies: []string{"192.0.2.0/24"},
			victim: func(o *TraefikOidc) {
				mustLogOut(t, o, "victim", "198.51.100.1:1000", "")
			},
			flood: func(o *TraefikOidc, i int) {
				frontchannelGET(t, o, fmt.Sprintf("flood-%d", i), "203.0.113.9:4000", "")
			},
		},
		{
			name:    "many IPv6 addresses in one /64",
			proxies: []string{"192.0.2.0/24"},
			victim: func(o *TraefikOidc) {
				mustLogOut(t, o, "victim", "[2001:db8:1::1]:1000", "")
			},
			flood: func(o *TraefikOidc, i int) {
				frontchannelGET(t, o, fmt.Sprintf("flood-%d", i), fmt.Sprintf("[2001:db8:2:0:%x::1]:4000", i+1), "")
			},
		},
		{
			name:    "many IPv6 /64s in one /48",
			proxies: []string{"192.0.2.0/24"},
			victim: func(o *TraefikOidc) {
				mustLogOut(t, o, "victim", "[2001:db8:1::1]:1000", "")
			},
			flood: func(o *TraefikOidc, i int) {
				frontchannelGET(t, o, fmt.Sprintf("flood-%d", i), fmt.Sprintf("[2001:db8:2:%x::1]:4000", i+1), "")
			},
		},
		{
			name:    "flooding client behind a trusted proxy",
			proxies: []string{"10.0.0.0/8"},
			victim: func(o *TraefikOidc) {
				mustLogOut(t, o, "victim", "10.0.0.1:1000", "198.51.100.1")
			},
			flood: func(o *TraefikOidc, i int) {
				frontchannelGET(t, o, fmt.Sprintf("flood-%d", i), "10.0.0.1:4000", "203.0.113.9")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oidc := newFairnessOIDC(t, tc.proxies)
			tc.victim(oidc)
			for i := 0; i < floods; i++ {
				tc.flood(oidc, i)
			}
			if !oidc.isSessionInvalidated("victim", "", time.Now().Add(-time.Hour)) {
				t.Fatal("victim tombstone evicted: logged-out session resurrected")
			}
			held := heldSIDs(oidc, "flood", floods)
			if held > maxFrontchannelMarkersPerSource {
				t.Errorf("markers held = %d, want <= %d", held, maxFrontchannelMarkersPerSource)
			}
			if _, ok := oidc.sessionInvalidationCache.Get(oidc.buildSessionInvalidationKey("sid", "flood-0")); !ok {
				t.Error("an admitted marker must never be removed")
			}
		})
	}
}

func TestFrontchannelLogout_ProxiedClientsAreDistinctSources(t *testing.T) {
	oidc := newFairnessOIDC(t, []string{"10.0.0.0/8"})
	// Victim and flood share the proxy peer; only X-Forwarded-For differs.
	mustLogOut(t, oidc, "victim", "10.0.0.1:1000", "198.51.100.1")
	for i := 0; i < 3*maxFrontchannelMarkers; i++ {
		frontchannelGET(t, oidc, fmt.Sprintf("flood-%d", i), "10.0.0.1:4000", "203.0.113.9")
	}
	if !oidc.isSessionInvalidated("victim", "", time.Now().Add(-time.Hour)) {
		t.Fatal("victim behind the same trusted proxy lost its tombstone")
	}
}

func TestPrefixKey(t *testing.T) {
	cases := []struct {
		name, ip string
		bits     int
		want     string
	}{
		{"ipv4 keeps the address", "198.51.100.7", markerIPv6PrefixBits, "198.51.100.7"},
		{"ipv4-mapped ipv6 is ipv4", "::ffff:198.51.100.7", markerIPv6PrefixBits, "198.51.100.7"},
		{"ipv6 by /48", "2001:db8:1:abcd::1", markerIPv6PrefixBits, "2001:db8:1::/48"},
		{"ipv6 by /64", "2001:db8:1:abcd::1", ipv6PrefixBits, "2001:db8:1:abcd::/64"},
		{"unparsable is its own key", "not-an-ip", markerIPv6PrefixBits, "not-an-ip"},
		{"empty", "", markerIPv6PrefixBits, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := prefixKey(tc.ip, tc.bits); got != tc.want {
				t.Fatalf("prefixKey(%q, %d) = %q, want %q", tc.ip, tc.bits, got, tc.want)
			}
		})
	}
	if limiterKey("2001:db8:1:abcd::1") != "2001:db8:1:abcd::/64" {
		t.Fatal("limiterKey must keep the /64 bucket")
	}
}

// One peer address can stand for every user. A flood from it must not stop a
// later logout from the same peer.
func TestFrontchannelLogout_VictimLogsOutAfterAFloodFromTheSamePeer(t *testing.T) {
	const peer = "10.0.0.1:1000"
	cases := []struct {
		name              string
		proxies           []string
		flooder, victimIP string
	}{
		{name: "load balancer, no trusted proxies"},
		{name: "trusted proxy names each client", proxies: []string{"10.0.0.0/8"}, flooder: "203.0.113.9", victimIP: "198.51.100.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oidc := newFairnessOIDC(t, tc.proxies)
			for i := 0; i < 5000; i++ {
				frontchannelGET(t, oidc, fmt.Sprintf("flood-%d", i), peer, tc.flooder)
			}
			mustLogOut(t, oidc, "victim", peer, tc.victimIP)
			if !oidc.isSessionInvalidated("victim", "", time.Now().Add(-time.Hour)) {
				t.Error("victim logout not recorded")
			}
		})
	}
}
