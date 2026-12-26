package traefikoidc

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Spellings that CGI-style upstreams read as an identity or configured header.
var spoofedSpellings = []string{
	"X_Forwarded_User",
	"x_user_groups",
	"X.User.Roles",
	"X-Auth_Request-Token",
	"X_Auth_Request_User",
	"X_User_Email",
	"x.proxy.secret",
}

// No client spelling of an identity or configured header may reach the upstream
// on any forwarding path.
func TestSpoofedHeaderSpellingsAreStripped(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) {
		bearerConfig(c)
		c.ExcludedURLs = []string{"/public"}
		c.AllowUnauthenticatedPreflight = true
		c.Headers = []TemplatedHeader{
			{Name: "X-User-Email", Value: "{{.Claims.email}}"},
			{Name: "X_Proxy_Secret", Value: "expected"},
		}
	})
	var upstream http.Header
	s.next = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { upstream = r.Header.Clone() })
	jar := s.login(t, p, nil)

	preflight := map[string]string{"Origin": "https://spa.test", "Access-Control-Request-Method": "GET"}
	cases := []struct {
		name, method, target string
		jar                  secJar
		headers              map[string]string
	}{
		{"excluded", http.MethodGet, "/public/x", nil, nil},
		{"preflight", http.MethodOptions, "/app", nil, preflight},
		{"sse", http.MethodGet, "/app", jar, secSSE},
		{"websocket", http.MethodGet, "/app", jar, secWebSocket},
		{"session", http.MethodGet, "/app", jar, secHTML},
		{"bearer", http.MethodGet, "/app", nil, bearer(p.accessToken(t))},
	}
	for _, c := range cases {
		upstream = nil
		headers := map[string]string{"X-Request-Id": "kept", "X_Request_Trace": "kept"}
		for k, v := range c.headers {
			headers[k] = v
		}
		for _, name := range spoofedSpellings {
			headers[name] = "spoofed"
		}
		r, _ := s.do(c.method, c.target, c.jar, headers)
		if upstream == nil {
			t.Errorf("%s: not forwarded: %d %s", c.name, r.Code, r.Body.String())
			continue
		}
		for name, values := range upstream {
			if strings.Contains(strings.Join(values, ","), "spoofed") {
				t.Errorf("%s: client header %q reached upstream", c.name, name)
			}
		}
		if upstream.Get("X-Request-Id") != "kept" || upstream.Get("X_Request_Trace") != "kept" {
			t.Errorf("%s: unrelated header removed", c.name)
		}
	}
}

// Trailers must obey the same rule, announced or not.
func TestSpoofedTrailersAreStripped(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) { c.ExcludedURLs = []string{"/public"} })
	got := make(chan http.Header, 1)
	s.next = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got <- r.Trailer.Clone()
	})
	srv := httptest.NewServer(s.TraefikOidc)
	t.Cleanup(srv.Close)

	for name, announce := range map[string]string{
		"announced":   "Trailer: X-Forwarded-User, X_User_Groups, X-Checksum\r\n",
		"unannounced": "",
	} {
		conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.WriteString(conn, "POST /public/x HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\n"+
			announce+"\r\n2\r\nhi\r\n0\r\nX-Forwarded-User: spoofed\r\nX_User_Groups: spoofed\r\nX-Checksum: kept\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		trailer := <-got
		for key, values := range trailer {
			if strings.Contains(strings.Join(values, ","), "spoofed") {
				t.Errorf("%s: client trailer %q reached upstream", name, key)
			}
		}
		if trailer.Get("X-Checksum") != "kept" {
			t.Errorf("%s: unrelated trailer removed: %v", name, trailer)
		}
	}
}
