package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Without the opt-in, cookie names and the Domain attribute stay as released,
// so existing sessions survive.
func TestDefaultCookiesAreUnchanged(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	jar := s.login(t, p, nil)
	if len(jar) == 0 {
		t.Fatal("no cookies")
	}
	for name, c := range jar {
		if strings.HasPrefix(name, "__Host-") || c.Domain != "app.example.com" {
			t.Errorf("cookie %s domain=%q", name, c.Domain)
		}
	}
}

func assertHostCookies(t *testing.T, cookies []*http.Cookie) {
	t.Helper()
	if len(cookies) == 0 {
		t.Error("no Set-Cookie headers")
	}
	for _, c := range cookies {
		if !strings.HasPrefix(c.Name, "__Host-") || c.Domain != "" || c.Path != "/" || !c.Secure {
			t.Errorf("cookie %s domain=%q path=%q secure=%v", c.Name, c.Domain, c.Path, c.Secure)
		}
	}
}

func TestHostOnlyCookies(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) {
		c.HostOnlyCookies = true
		c.ForceHTTPS = false
		c.StripAuthCookies = true
	})
	var upstream *http.Request
	s.next = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { upstream = r.Clone(r.Context()) })
	jar := s.login(t, p, nil)

	all := make([]*http.Cookie, 0, len(jar))
	for _, c := range jar {
		all = append(all, c)
	}
	assertHostCookies(t, all)

	// send returns whether the request reached the backend.
	send := func(extra ...*http.Cookie) bool {
		upstream = nil
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
		req.Header.Set("Accept", "text/html")
		for _, c := range extra {
			req.AddCookie(c)
		}
		for _, c := range jar {
			if c.MaxAge >= 0 && c.Value != "" {
				req.AddCookie(c)
			}
		}
		s.ServeHTTP(httptest.NewRecorder(), req)
		return upstream != nil
	}

	t.Run("session works and is stripped", func(t *testing.T) {
		// A cookie left from before the opt-in has no prefix.
		if !send(&http.Cookie{Name: defaultCookiePrefix + "s_0", Value: "tossed"}) {
			t.Fatal("session rejected")
		}
		if got := upstream.Header.Get("Cookie"); strings.Contains(got, defaultCookiePrefix) {
			t.Errorf("session cookie reached upstream: %.60s", got)
		}
	})
	t.Run("duplicate name", func(t *testing.T) {
		name := s.sessionManager.combinedChunkCookieName(0)
		if send(&http.Cookie{Name: name, Value: "tossed"}) {
			t.Error("request with a duplicate session cookie name accepted")
		}
		if send(jar[name]) {
			t.Error("request with a repeated session cookie accepted")
		}
	})
	t.Run("logout deletions", func(t *testing.T) {
		r, _ := s.do(http.MethodGet, s.logoutURLPath, jar.clone(), secHTML)
		assertHostCookies(t, r.Result().Cookies())
	})
}

func TestHostOnlyCookiesConfig(t *testing.T) {
	cases := []struct {
		name, domain, path string
		ok                 bool
	}{
		{"alone", "", "", true},
		{"root path", "", "/", true},
		{"with cookieDomain", "example.com", "", false},
		{"with cookiePath", "", "/app", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := CreateConfig()
			cfg.ProviderURL = "https://idp.example.com"
			cfg.ClientID, cfg.ClientSecret, cfg.CallbackURL = "client", "secret", "/callback"
			cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
			cfg.HostOnlyCookies, cfg.CookieDomain, cfg.CookiePath = true, c.domain, c.path
			if err := cfg.Validate(); (err == nil) != c.ok {
				t.Errorf("err=%v, want ok=%v", err, c.ok)
			}
		})
	}
}
