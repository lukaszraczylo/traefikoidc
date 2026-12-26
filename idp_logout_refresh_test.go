package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// backchannelLogout posts a signed logout token carrying claim=value.
func backchannelLogout(t *testing.T, s secPlugin, p *secIdP, claim, value string) {
	t.Helper()
	now := time.Now()
	token := signRSAJWTForTest(t, p.key, "k", map[string]any{
		"iss": p.srv.URL, "aud": "client", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": randomHex(16),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		claim:    value,
	})
	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/bclogout", strings.NewReader("logout_token="+url.QueryEscape(token)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("backchannel logout: %d %s", rr.Code, rr.Body.String())
	}
}

func TestIdPLogoutSurvivesRefresh(t *testing.T) {
	for _, claim := range []string{"sid", "sub"} {
		t.Run(claim, func(t *testing.T) {
			p := newSecIdP(t)
			p.user = claim + "-user@example.com"
			p.ttl = 30 * time.Second // due for refresh on the next request
			s := newSecPlugin(t, p, func(c *Config) { c.TMBSessionURL = "/tmb/session" })
			jar := s.login(t, p, nil)
			value := p.user
			if claim == "sid" {
				value = "SID-" + p.user
			}
			backchannelLogout(t, s, p, claim, value)
			// A refreshed ID token now has an iat after the logout.
			time.Sleep(1100 * time.Millisecond)

			if r, _ := s.do(http.MethodPost, "/tmb/session", jar.clone(), nil); r.Code != http.StatusUnauthorized {
				t.Errorf("token endpoint: status=%d", r.Code)
			}
			assertLoggedOut(t, s, p, jar)

			again := s.login(t, p, jar.clone())
			if r, hit := s.do(http.MethodGet, "/app", again, secSSE); !hit {
				t.Errorf("login after IdP logout: status=%d", r.Code)
			}
		})
	}
}

// A provider that re-issues an ID token must not move the login time forward.
func TestIdPLogoutUsesSessionCreationTime(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	jar := s.login(t, p, nil)
	backchannelLogout(t, s, p, "sub", p.user)
	time.Sleep(1100 * time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	for _, c := range jar {
		req.AddCookie(c)
	}
	session, err := s.sessionManager.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	session.SetIDToken(p.token(t, "client", time.Now().Add(time.Hour+time.Second)))
	rr := httptest.NewRecorder()
	if err := session.Save(req, rr); err != nil {
		t.Fatal(err)
	}
	jar.add(rr)
	if r, hit := s.do(http.MethodGet, "/app", jar, secHTML); hit {
		t.Errorf("status=%d: the backend served a logged-out session", r.Code)
	}
}
