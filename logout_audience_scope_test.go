package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServeHTTP_IdPLogoutReachesSiblingWithOtherAudience(t *testing.T) {
	t.Parallel()
	const issuer = "https://issuer.example.com"
	cache := NewCache()
	instance := func(audience string) *TraefikOidc {
		oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		oidc.clientID, oidc.audience = "app", audience
		oidc.tokenCache = NewTokenCache()
		oidc.tokenCache.SetNamespace(issuer + "|app|" + audience)
		oidc.sessionInvalidationCache = cache
		oidc.enableFrontchannelLogout = true
		oidc.frontchannelLogoutPath = "/fc-logout"
		return oidc
	}
	web, api, plain := instance("https://web.example.com"), instance("https://api.example.com"), instance("app")

	serve := func(oidc *TraefikOidc, sid string) int {
		claims := defaultBearerClaims()
		claims["aud"], claims["sid"] = oidc.audience, sid
		claims["iat"] = float64(time.Now().Add(-time.Minute).Unix())
		token := makeBearerJWT(t, defaultBearerHeader(), claims)
		seedVerified(t, oidc, token, claims)
		req := httptest.NewRequest(http.MethodGet, "/api/work", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)
		return rw.Code
	}
	logout := func(oidc *TraefikOidc, sid string) {
		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/fc-logout?iss="+issuer+"&sid="+sid, nil))
		if rw.Code != http.StatusOK {
			t.Fatalf("logout: status=%d", rw.Code)
		}
	}

	logout(web, "sid-web")
	logout(plain, "sid-plain")
	for _, sid := range []string{"sid-web", "sid-plain"} {
		for _, oidc := range []*TraefikOidc{web, api, plain} {
			if code := serve(oidc, sid); code != http.StatusUnauthorized {
				t.Errorf("%s on %s: status=%d, want 401", sid, oidc.audience, code)
			}
		}
	}
	if code := serve(api, "sid-other"); code != http.StatusOK {
		t.Errorf("unrelated sid: status=%d", code)
	}

	// A record that an earlier release wrote under the audience scope.
	cache.Set("session_invalidation:"+issuer+"|app|https://api.example.com|sid:sid-old", time.Now().Unix(), time.Hour)
	if code := serve(api, "sid-old"); code != http.StatusUnauthorized {
		t.Errorf("old record: status=%d, want 401", code)
	}
}
