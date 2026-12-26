package traefikoidc

import (
	"net/http"
	"testing"
	"time"
)

func secStreams() map[string]struct {
	method  string
	headers map[string]string
} {
	return map[string]struct {
		method  string
		headers map[string]string
	}{
		"sse get":   {http.MethodGet, secSSE},
		"sse post":  {http.MethodPost, secSSE},
		"websocket": {http.MethodGet, secWebSocket},
	}
}

func assertStreams(t *testing.T, s secPlugin, jar secJar, want int) {
	t.Helper()
	for name, c := range secStreams() {
		r, hit := s.do(c.method, "/app", jar, c.headers)
		if r.Code != want || hit != (want == http.StatusOK) {
			t.Errorf("%s: status=%d backend=%v, want status %d", name, r.Code, hit, want)
		}
	}
}

func TestStreamBypassRejectsLoggedOutSession(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	jar := s.login(t, p, nil)
	assertStreams(t, s, jar, http.StatusOK)
	stolen := jar.clone()
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
	assertStreams(t, s, stolen, http.StatusUnauthorized)
}

func TestStreamBypassVerifiesSessionToken(t *testing.T) {
	p := newSecIdP(t)
	other := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	valid := time.Now().Add(time.Hour)
	// Past the clock-skew leeway: the documented tolerance for long streams.
	expired := time.Now().Add(-time.Hour)

	cases := []struct {
		name      string
		id, acc   string
		want      int
		accExpiry time.Time
	}{
		{"valid", p.token(t, "client", valid), p.token(t, "client", valid), http.StatusOK, valid},
		{"expired but authentic", p.token(t, "client", expired), p.token(t, "client", expired), http.StatusOK, expired},
		{"foreign signature", other.token(t, "client", valid), other.token(t, "client", valid), http.StatusUnauthorized, valid},
		{"foreign signature, expired", other.token(t, "client", expired), other.token(t, "client", expired), http.StatusUnauthorized, expired},
		{"wrong audience", p.token(t, "someone-else", valid), p.token(t, "someone-else", valid), http.StatusUnauthorized, valid},
		{"garbage", "a.b.c", "a.b.c", http.StatusUnauthorized, valid},
		{"opaque access token, authentic ID token", p.token(t, "client", valid), "opaque-access-token-1234567890", http.StatusOK, valid},
		{"opaque access token, foreign ID token", other.token(t, "client", valid), "opaque-access-token-1234567890", http.StatusUnauthorized, valid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertStreams(t, s, s.mint(t, c.id, c.acc, "", c.accExpiry), c.want)
		})
	}
}

func TestStreamBypassOpaqueIntrospection(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) { c.AllowOpaqueTokens = true })
	valid := time.Now().Add(time.Hour)
	expired := time.Now().Add(-time.Hour)
	revoked := "opaque-revoked-" + randomHex(8)
	lapsed := "opaque-lapsed-" + randomHex(8)
	p.inactive[revoked], p.inactive[lapsed] = true, true

	cases := []struct {
		name, access string
		exp          time.Time
		want         int
	}{
		{"active", "opaque-active-" + randomHex(8), valid, http.StatusOK},
		{"revoked before expiry", revoked, valid, http.StatusUnauthorized},
		{"inactive because expired", lapsed, expired, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertStreams(t, s, s.mint(t, p.token(t, "client", c.exp), c.access, "", c.exp), c.want)
		})
	}
}

func TestStreamBypassSurvivesJWKSOutageForVerifiedSession(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	jar := s.login(t, p, nil)
	p.mu.Lock()
	p.jwksDown = true
	p.mu.Unlock()
	assertStreams(t, s, jar, http.StatusOK)
}
