package traefikoidc

import (
	"net/http"
	"testing"
	"time"
)

// assertLoggedOut checks that no path serves jar and that no refresh happens.
func assertLoggedOut(t *testing.T, s secPlugin, p *secIdP, jar secJar) {
	t.Helper()
	before := p.refreshCount()
	if r, hit := s.do(http.MethodGet, "/app", jar.clone(), secHTML); hit || r.Code != http.StatusFound {
		t.Errorf("navigation: status=%d backend=%v, want a redirect to the provider", r.Code, hit)
	}
	if r, hit := s.do(http.MethodGet, "/app", jar.clone(), map[string]string{"Accept": "application/json"}); hit || r.Code != http.StatusUnauthorized {
		t.Errorf("ajax: status=%d backend=%v, want 401", r.Code, hit)
	}
	assertStreams(t, s, jar, http.StatusUnauthorized)
	if got := p.refreshCount(); got != before {
		t.Errorf("refresh grants after logout: %d", got-before)
	}
}

func TestLogoutRefusesRevokedRefreshToken(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	jar := s.login(t, p, nil)
	stolen := jar.clone()
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
	assertLoggedOut(t, s, p, stolen)
}

func TestLogoutRejectsOlderCookieCopy(t *testing.T) {
	p := newSecIdP(t)
	// Inside the refresh grace period, so the next request rotates the tokens.
	p.ttl = 30 * time.Second
	s := newSecPlugin(t, p, nil)

	other := s.login(t, p, nil)
	jar := s.login(t, p, nil)
	old := jar.clone()
	r, hit := s.do(http.MethodGet, "/app", jar, secHTML)
	jar.add(r)
	if !hit || p.refreshCount() != 1 {
		t.Fatalf("rotation: status=%d refreshes=%d", r.Code, p.refreshCount())
	}
	r, _ = s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
	jar.add(r)
	assertLoggedOut(t, s, p, old)

	if r, hit := s.do(http.MethodGet, "/app", other, secHTML); !hit {
		t.Errorf("another login of the same user must survive: status=%d", r.Code)
	}
	again := s.login(t, p, jar)
	if r, hit := s.do(http.MethodGet, "/app", again, secSSE); !hit {
		t.Errorf("login after logout: status=%d", r.Code)
	}
}

// Sessions written by an earlier release carry no login id.
func TestLogoutRejectsOlderCopyOfExistingSession(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	soon := time.Now().Add(30 * time.Second)
	jar := s.mint(t, p.token(t, "client", soon), p.token(t, "client", soon), "refresh-old-"+randomHex(8), soon)
	old := jar.clone()
	r, hit := s.do(http.MethodGet, "/app", jar, secHTML)
	jar.add(r)
	if !hit || p.refreshCount() != 1 {
		t.Fatalf("rotation: status=%d refreshes=%d", r.Code, p.refreshCount())
	}
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
	assertLoggedOut(t, s, p, old)
}

func TestLogoutRejectsOlderCopyAtTokenEndpoint(t *testing.T) {
	p := newSecIdP(t)
	p.ttl = 30 * time.Second
	s := newSecPlugin(t, p, func(c *Config) { c.TMBSessionURL = "/tmb/session" })
	jar := s.login(t, p, nil)
	old := jar.clone()
	r, _ := s.do(http.MethodGet, "/app", jar, secHTML)
	jar.add(r)
	s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
	before := p.refreshCount()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if r, _ := s.do(method, "/tmb/session", old.clone(), nil); r.Code != http.StatusUnauthorized {
			t.Errorf("%s: status=%d body=%s", method, r.Code, r.Body.String())
		}
	}
	if got := p.refreshCount(); got != before {
		t.Errorf("refresh grants after logout: %d", got-before)
	}
}
