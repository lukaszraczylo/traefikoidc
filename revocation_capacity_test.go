package traefikoidc

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

const floodRevocations = 6000

func TestRevokedSessionStaysRevokedUnderCapacityPressure(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	jar := s.login(t, p, nil)
	stolen := jar.clone()
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)

	for i := 0; i < floodRevocations; i++ {
		s.RevokeToken(fmt.Sprintf("opaque-flood-%d", i))
		if err := s.invalidateSession(fmt.Sprintf("sid-%d", i), ""); err != nil {
			t.Fatal(err)
		}
	}

	assertLoggedOut(t, s, p, stolen)
}

func TestRevokedBearerStaysRevokedUnderCapacityPressure(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	p := newSecIdP(t)
	s := newSecPlugin(t, p, bearerConfig)
	token := p.accessToken(t)
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); !hit {
		t.Fatalf("bearer before revocation: %d", r.Code)
	}
	s.RevokeToken(token)
	for i := 0; i < floodRevocations; i++ {
		s.RevokeToken(fmt.Sprintf("opaque-flood-%d", i))
	}
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); hit {
		t.Fatalf("revoked bearer accepted: %d", r.Code)
	}
}

func TestRetainingCacheRefusesInsteadOfEvicting(t *testing.T) {
	newCache := func() *UniversalCache {
		c := NewUniversalCache(UniversalCacheConfig{
			Type: CacheTypeBlacklist, MaxSize: 2, MaxMemoryBytes: 1,
			DefaultTTL: time.Hour, RetainUnexpired: true, SkipAutoCleanup: true,
		})
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	t.Run("full of live entries", func(t *testing.T) {
		c := newCache()
		_ = c.Set("a", true, time.Hour)
		_ = c.Set("b", true, time.Hour)
		if err := c.Set("a", true, time.Hour); err != nil {
			t.Fatalf("rewrite of a held key refused: %v", err)
		}
		if c.LostBefore() != 0 {
			t.Fatal("loss reported before anything was lost")
		}
		if err := c.Set("c", true, time.Hour); err == nil {
			t.Fatal("third key accepted")
		}
		c.SetMaxSize(1)
		for _, key := range []string{"a", "b"} {
			if _, ok := c.Get(key); !ok {
				t.Errorf("live entry %q evicted", key)
			}
		}
		if c.LostBefore() == 0 {
			t.Fatal("refused entry not reported")
		}
	})

	t.Run("expired entries make room", func(t *testing.T) {
		c := newCache()
		_ = c.Set("a", true, -time.Second)
		_ = c.Set("b", true, time.Hour)
		if err := c.Set("c", true, time.Hour); err != nil {
			t.Fatalf("refused with an expired entry held: %v", err)
		}
		if c.LostBefore() != 0 {
			t.Fatal("loss reported")
		}
	})

	t.Run("loss ends with the lost entry's lifetime", func(t *testing.T) {
		c := newCache()
		_ = c.Set("a", true, time.Hour)
		_ = c.Set("b", true, time.Hour)
		_ = c.Set("c", true, -time.Second)
		if c.LostBefore() != 0 {
			t.Fatal("expired loss still reported")
		}
	})
}

// When a revocation cannot be recorded, every login made up to then is refused
// and a later login works.
func TestLostRevocationFailsClosed(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	p := newSecIdP(t)
	s := newSecPlugin(t, p, bearerConfig)
	blacklist := GetUniversalCacheManager(nil).GetBlacklistCache()
	invalidation := GetUniversalCacheManager(nil).GetSessionInvalidationCache()

	jar := s.login(t, p, nil)
	bystander := s.login(t, p, nil)
	token := p.accessToken(t)
	stolen := jar.clone()

	blacklist.SetMaxSize(1)
	invalidation.SetMaxSize(1)
	_ = blacklist.Set("filler", true, time.Hour)
	_ = invalidation.Set("filler", true, time.Hour)
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)

	assertLoggedOut(t, s, p, stolen)
	if r, hit := s.do(http.MethodGet, "/app", bystander.clone(), secHTML); hit {
		t.Errorf("older login served while a revocation is missing: %d", r.Code)
	}
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); hit {
		t.Errorf("older bearer token served while a revocation is missing: %d", r.Code)
	}

	time.Sleep(1100 * time.Millisecond)
	again := s.login(t, p, bystander)
	if r, hit := s.do(http.MethodGet, "/app", again, secHTML); !hit {
		t.Errorf("new login refused: %d", r.Code)
	}
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(p.accessToken(t))); !hit {
		t.Errorf("new bearer token refused: %d", r.Code)
	}
}
