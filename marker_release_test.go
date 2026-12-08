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

func TestMarkerQuota_Release(t *testing.T) {
	t.Run("released key is never evicted and frees its slot", func(t *testing.T) {
		var q markerQuota
		q.admit("s1", "keep", 3)
		q.admit("s1", "a", 3)
		q.admit("s2", "b", 3)
		q.release("keep")
		if n := q.len(); n != 2 {
			t.Fatalf("len after release = %d, want 2", n)
		}
		for i := 0; i < 20; i++ {
			if got := q.admit("s1", fmt.Sprintf("f%d", i), 3); got == "keep" {
				t.Fatal("released key returned for eviction")
			}
		}
		if n := q.len(); n != 3 {
			t.Fatalf("len = %d, want limit 3", n)
		}
	})

	t.Run("release of unknown key is a no-op", func(t *testing.T) {
		var q markerQuota
		q.release("missing")
		q.admit("s1", "a", 2)
		q.release("missing")
		if n := q.len(); n != 1 {
			t.Fatalf("len = %d, want 1", n)
		}
	})

	t.Run("releasing a source's last key removes the source", func(t *testing.T) {
		var q markerQuota
		q.admit("s1", "a", 2)
		q.release("a")
		if n := q.sources(); n != 0 {
			t.Fatalf("sources = %d, want 0", n)
		}
		if got := q.admit("s2", "b", 1); got != "" {
			t.Fatalf("admit after release evicted %q", got)
		}
	})

	t.Run("non-positive limit never evicts or panics", func(t *testing.T) {
		var q markerQuota
		for _, limit := range []int{0, -1} {
			if got := q.admit("s1", fmt.Sprintf("k%d", limit), limit); got != "" {
				t.Fatalf("limit %d evicted %q", limit, got)
			}
		}
	})
}

// A signed back-channel logout that rewrites a sid marker first admitted by
// the unauthenticated front-channel endpoint must survive a later flood from
// the same source: the quota must not delete it on the flood's behalf.
func TestBackchannelMarkerSurvivesFrontchannelFlood(t *testing.T) {
	h := newR87LogoutHarness(t)
	o := h.oidc
	o.issuerURL = "https://provider.example.com"
	o.frontchannelLogoutPath = "/frontchannel-logout"

	frontchannel := func(sid string) {
		q := url.Values{"iss": {o.issuerURL}, "sid": {sid}}
		req := httptest.NewRequest(http.MethodGet, "/frontchannel-logout?"+q.Encode(), nil)
		req.RemoteAddr = "198.51.100.2:1000"
		rw := httptest.NewRecorder()
		o.handleFrontchannelLogout(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("front-channel sid %q: status %d", sid, rw.Code)
		}
	}

	frontchannel("session-1")
	claims := r87BaseClaims()
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	if code := h.post(claims); code != http.StatusOK {
		t.Fatalf("back-channel logout status %d", code)
	}
	for i := 0; i < maxFrontchannelMarkers+50; i++ {
		frontchannel(fmt.Sprintf("flood-%d", i))
	}
	key := o.buildSessionInvalidationKey("sid", "session-1")
	if _, ok := o.sessionInvalidationCache.Get(key); !ok {
		t.Fatal("back-channel sid marker deleted by front-channel quota eviction")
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
