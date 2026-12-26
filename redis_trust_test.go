package traefikoidc

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func newRedisPlugin(t *testing.T, p *secIdP, mod func(*Config)) (secPlugin, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	s := newSecPlugin(t, p, func(c *Config) {
		c.Redis = &RedisConfig{Enabled: true, Address: mr.Addr(), KeyPrefix: "t:"}
		if mod != nil {
			mod(c)
		}
	})
	return s, mr
}

func assertNoTokenInKeys(t *testing.T, mr *miniredis.Miniredis, tokens ...string) {
	t.Helper()
	for _, key := range mr.Keys() {
		for _, token := range tokens {
			if token != "" && strings.Contains(key, token) {
				t.Errorf("raw token in Redis key name %q", key[:min(len(key), 60)])
			}
		}
	}
}

func TestRedisKeyNamesHoldNoRawToken(t *testing.T) {
	p := newSecIdP(t)
	s, mr := newRedisPlugin(t, p, bearerConfig)
	token := p.accessToken(t)
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); !hit {
		t.Fatalf("bearer: %d", r.Code)
	}
	assertNoTokenInKeys(t, mr, token)
	s.RevokeToken(token)
	assertNoTokenInKeys(t, mr, token)
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); hit {
		t.Fatalf("revoked bearer accepted: %d", r.Code)
	}

	p.opaque = true
	jar := s.login(t, p, nil)
	req, _ := http.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	for _, c := range jar {
		req.AddCookie(c)
	}
	session, err := s.sessionManager.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	tokens := []string{session.GetAccessToken(), session.GetIDToken(), session.GetRefreshToken()}
	session.returnToPoolSafely()
	s.do(http.MethodGet, "/app", jar.clone(), secHTML)
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
	assertNoTokenInKeys(t, mr, tokens...)
}

// An entry planted in Redis must not stand in for signature verification.
func TestPlantedRedisVerdictIsNotTrusted(t *testing.T) {
	p := newSecIdP(t)
	s, mr := newRedisPlugin(t, p, bearerConfig)
	token := forgedToken(p, "k", 1)
	claims := `{"iss":"` + p.srv.URL + `","aud":"client","sub":"admin","scope":"api","exp":9999999999,"iat":` +
		strings.Repeat("1", 1) + `}`
	ns := s.tokenCache.Namespace()
	for _, key := range []string{"t:token:t-" + ns + "|" + token, "t:token:t-" + token} {
		if err := mr.Set(key, "\x01"+claims); err != nil {
			t.Fatal(err)
		}
	}
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); hit {
		t.Fatalf("planted verdict accepted: %d", r.Code)
	}
}

func TestPlantedRedisRefreshResultIsNotTrusted(t *testing.T) {
	p := newSecIdP(t)
	s, mr := newRedisPlugin(t, p, nil)
	planted := "\x01" + `{"access_token":"a","id_token":"i","refresh_token":"r"}`
	key := s.instanceCacheKey(refreshResultCacheKey("victim-session"))
	for _, name := range mr.Keys() {
		t.Logf("existing key %s", name)
	}
	for _, full := range []string{"t:token:" + key, "t:refresh:" + key} {
		if err := mr.Set(full, planted); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := s.lookupCachedRefreshResult("victim-session"); ok {
		t.Fatalf("planted refresh result accepted: %+v", got)
	}
	s.cacheRefreshResult("real", &TokenResponse{AccessToken: "secret-access", RefreshToken: "secret-refresh"})
	got, ok := s.lookupCachedRefreshResult("real")
	if !ok || got.AccessToken != "secret-access" || got.RefreshToken != "secret-refresh" {
		t.Fatalf("genuine refresh result lost: %v %+v", ok, got)
	}
}

// A replica on the previous release names revocations by the raw token.
func TestRevocationFromPreviousReleaseIsHonored(t *testing.T) {
	p := newSecIdP(t)
	s, mr := newRedisPlugin(t, p, bearerConfig)
	for name, prefix := range map[string]string{"blacklist": "t:blacklist:", "token": "t:token:"} {
		token := p.accessToken(t)
		if err := mr.Set(prefix+token, "\x01true"); err != nil {
			t.Fatal(err)
		}
		mr.SetTTL(prefix+token, time.Hour)
		if r, hit := s.do(http.MethodGet, "/api", nil, bearer(token)); hit {
			t.Errorf("%s: revoked bearer accepted: %d", name, r.Code)
		}
	}
}

func TestPlantedRedisProviderMetadataIsNotTrusted(t *testing.T) {
	p := newSecIdP(t)
	s, mr := newRedisPlugin(t, p, nil)
	cache := s.metadataCache
	if err := cache.Set(p.srv.URL, &ProviderMetadata{Issuer: p.srv.URL, JWKSURL: p.srv.URL + "/jwks"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, key := range mr.Keys() {
		if !strings.Contains(key, "metadata:") {
			continue
		}
		if err := mr.Set(key, "\x00"+`{"issuer":"`+p.srv.URL+`","jwks_uri":"https://attacker.example/jwks"}`); err != nil {
			t.Fatal(err)
		}
	}
	got, ok := cache.Get(p.srv.URL)
	if !ok || got.JWKSURL != p.srv.URL+"/jwks" {
		t.Fatalf("planted metadata returned: %v %+v", ok, got)
	}
}
