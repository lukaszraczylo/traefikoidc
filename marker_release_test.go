package traefikoidc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// A signed back-channel logout that rewrites a sid marker first admitted by
// the unauthenticated front-channel endpoint must survive a later flood from
// the same peer, and that flood must not stop a victim behind a load balancer.
func TestBackchannelMarkerSurvivesFrontchannelFlood(t *testing.T) {
	const peer = "198.51.100.2:1000"
	cases := []struct {
		name     string
		proxies  []string
		balancer bool // the peer stands for every user
	}{
		{name: "load balancer, no trusted proxies", balancer: true},
		{name: "direct client over its own cap", proxies: []string{"192.0.2.0/24"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newR87LogoutHarness(t)
			o := h.oidc
			o.issuerURL = "https://provider.example.com"
			o.frontchannelLogoutPath = "/frontchannel-logout"
			proxies, err := parseTrustedProxies(tc.proxies)
			if err != nil {
				t.Fatal(err)
			}
			o.trustedProxies = proxies
			// The harness cache is a mock without a quota.
			o.sessionInvalidationCache = newFairnessOIDC(t, nil).sessionInvalidationCache

			frontchannel := func(sid string) int {
				q := url.Values{"iss": {o.issuerURL}, "sid": {sid}}
				req := httptest.NewRequest(http.MethodGet, "/frontchannel-logout?"+q.Encode(), nil)
				req.RemoteAddr = peer
				rw := httptest.NewRecorder()
				o.handleFrontchannelLogout(rw, req)
				return rw.Code
			}

			if code := frontchannel("session-1"); code != http.StatusOK {
				t.Fatalf("victim front-channel logout: status %d", code)
			}
			claims := r87BaseClaims()
			claims["exp"] = time.Now().Add(time.Hour).Unix()
			if code := h.post(claims); code != http.StatusOK {
				t.Fatalf("back-channel logout status %d", code)
			}
			refused := 0
			for i := 0; i < maxFrontchannelMarkersPerSource+50; i++ {
				if code := frontchannel(fmt.Sprintf("flood-%d", i)); code != http.StatusOK && code != http.StatusServiceUnavailable {
					t.Fatalf("flood %d: status %d", i, code)
				} else if code == http.StatusServiceUnavailable {
					refused++
				}
			}
			if (refused == 0) != tc.balancer {
				t.Errorf("flood requests refused: %d", refused)
			}
			key := o.buildSessionInvalidationKey("sid", "session-1")
			if _, ok := o.sessionInvalidationCache.Get(key); !ok {
				t.Fatal("back-channel sid marker deleted by front-channel quota pressure")
			}
			if tc.balancer {
				if code := frontchannel("session-2"); code != http.StatusOK {
					t.Errorf("victim logout after the flood: status %d, want 200", code)
				}
			}
		})
	}
}

// A concurrent drain between building a universal manager and publishing the
// wrapper must not leave a closed manager in the registry.
func TestGetGlobalCacheManager_NeverPublishesDrainedManager(t *testing.T) {
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = GetGlobalCacheManagerWithConfig(nil, nil)
		}()
		go func() {
			defer wg.Done()
			_ = CleanupGlobalCacheManager()
		}()
	}
	wg.Wait()

	cm := GetGlobalCacheManagerWithConfig(nil, nil)
	universalCacheRegistryMu.Lock()
	live := false
	for _, m := range universalCacheRegistry {
		if m == cm.manager {
			live = true
		}
	}
	universalCacheRegistryMu.Unlock()
	if !live {
		t.Fatal("registry handed out a CacheManager whose universal manager was drained")
	}
}
