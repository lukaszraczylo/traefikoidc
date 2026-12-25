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
// the same source: the quota must not delete it on the flood's behalf.
func TestBackchannelMarkerSurvivesFrontchannelFlood(t *testing.T) {
	h := newR87LogoutHarness(t)
	o := h.oidc
	o.issuerURL = "https://provider.example.com"
	proxies, err := parseTrustedProxies([]string{"192.0.2.0/24"}) // the client connects directly
	if err != nil {
		t.Fatal(err)
	}
	o.trustedProxies = proxies
	o.frontchannelLogoutPath = "/frontchannel-logout"

	frontchannel := func(sid string) {
		q := url.Values{"iss": {o.issuerURL}, "sid": {sid}}
		req := httptest.NewRequest(http.MethodGet, "/frontchannel-logout?"+q.Encode(), nil)
		req.RemoteAddr = "198.51.100.2:1000"
		rw := httptest.NewRecorder()
		o.handleFrontchannelLogout(rw, req)
		if rw.Code != http.StatusOK && rw.Code != http.StatusServiceUnavailable {
			t.Fatalf("front-channel sid %q: status %d", sid, rw.Code)
		}
	}

	frontchannel("session-1")
	claims := r87BaseClaims()
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	if code := h.post(claims); code != http.StatusOK {
		t.Fatalf("back-channel logout status %d", code)
	}
	for i := 0; i < maxFrontchannelMarkersPerSource+50; i++ {
		frontchannel(fmt.Sprintf("flood-%d", i))
	}
	key := o.buildSessionInvalidationKey("sid", "session-1")
	if _, ok := o.sessionInvalidationCache.Get(key); !ok {
		t.Fatal("back-channel sid marker deleted by front-channel quota pressure")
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
