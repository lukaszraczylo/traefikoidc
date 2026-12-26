package traefikoidc

import (
	"net/http"
	"strings"
	"testing"
)

// stripAuthCookies holds on every path that forwards a request.
func TestStripAuthCookiesOnEveryForwardingPath(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) {
		c.StripAuthCookies = true
		c.ExcludedURLs = []string{"/public"}
		c.AllowUnauthenticatedPreflight = true
	})
	var upstream *http.Request
	s.next = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { upstream = r.Clone(r.Context()) })
	jar := s.login(t, p, nil)
	jar["app"] = &http.Cookie{Name: "app", Value: "kept"}

	cases := []struct {
		name, method, target string
		headers              map[string]string
	}{
		{"excluded", http.MethodGet, "/public/x", nil},
		{"preflight", http.MethodOptions, "/app", map[string]string{"Origin": "https://spa.test", "Access-Control-Request-Method": "GET"}},
		{"sse", http.MethodGet, "/app", secSSE},
		{"websocket", http.MethodGet, "/app", secWebSocket},
		{"session", http.MethodGet, "/app", secHTML},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			upstream = nil
			r, _ := s.do(c.method, c.target, jar.clone(), c.headers)
			if upstream == nil {
				t.Fatalf("not forwarded: %d", r.Code)
			}
			for _, cookie := range upstream.Cookies() {
				if strings.HasPrefix(cookie.Name, s.sessionManager.GetCookiePrefix()) {
					t.Errorf("session cookie %s reached upstream", cookie.Name)
				}
			}
			if got, err := upstream.Cookie("app"); err != nil || got.Value != "kept" {
				t.Errorf("unrelated cookie lost: %v", err)
			}
		})
	}
}
