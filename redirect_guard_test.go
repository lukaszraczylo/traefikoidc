package traefikoidc

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// sink is a second host that counts what reaches it.
type sink struct {
	*httptest.Server
	hits *atomic.Int64
}

func newSink(t *testing.T, tls bool) sink {
	t.Helper()
	hits := &atomic.Int64{}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "{}")
	})
	srv := httptest.NewUnstartedServer(h)
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return sink{Server: srv, hits: hits}
}

// redirector answers 307 with the target of the "to" query parameter, and 200
// on /final.
func newRedirector(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			_, _ = io.WriteString(w, "{}")
			return
		}
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The token request carries the client secret, so it must not follow a
// redirect to another host.
func TestTokenRedirectDoesNotLeakClientSecret(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	other := newSink(t, true)
	redirect := newRedirector(t)
	// A metadata refresh would overwrite the token endpoint below.
	atomic.StoreInt32(&s.metadataRefreshStartedAtomic, 1)
	jar := secJar{}
	r, _ := s.do(http.MethodGet, "/app", jar, secHTML)
	jar.add(r)
	loc, err := url.Parse(r.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	s.metadataMu.Lock()
	s.tokenURL = redirect.URL + "/token?to=" + url.QueryEscape(other.URL+"/steal")
	s.metadataMu.Unlock()

	r, _ = s.do(http.MethodGet, "/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), jar, secHTML)
	if n := other.hits.Load(); n != 0 {
		t.Errorf("token request reached another host %d times (status %d)", n, r.Code)
	}
}

func TestOutboundRedirectRules(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) { c.AllowPrivateIPAddresses = false })
	redirect := newRedirector(t)
	other := newSink(t, true)
	plain := newSink(t, false)

	cases := []struct {
		name, method, to string
		auth             bool
		followed         bool
	}{
		{"same host POST", http.MethodPost, redirect.URL + "/final", true, true},
		{"relative GET", http.MethodGet, "/final", false, true},
		{"public GET to another host", http.MethodGet, other.URL, false, true},
		{"POST to another host", http.MethodPost, other.URL, false, false},
		{"Authorization to another host", http.MethodGet, other.URL, true, false},
		{"https to http", http.MethodGet, plain.URL, false, false},
		{"https to http on another name", http.MethodGet, strings.Replace(plain.URL, "127.0.0.1", "localhost", 1), false, false},
		{"metadata service", http.MethodGet, "https://169.254.169.254/latest", false, false},
		{"private address", http.MethodGet, "https://10.255.255.1/x", false, false},
		{"other scheme", http.MethodGet, "ftp://example.com/x", false, false},
	}
	clients := map[string]*http.Client{"default": s.httpClient, "token": s.tokenHTTPClient}
	for kind, client := range clients {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				before := other.hits.Load() + plain.hits.Load()
				req, err := http.NewRequestWithContext(t.Context(), c.method, redirect.URL+"/r?to="+url.QueryEscape(c.to), strings.NewReader("client_secret=s"))
				if err != nil {
					t.Fatal(err)
				}
				if c.auth {
					req.SetBasicAuth("client", "secret")
				}
				resp, err := client.Do(req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				followed := err == nil && resp.StatusCode == http.StatusOK
				if followed != c.followed {
					t.Errorf("followed=%v err=%v, want %v", followed, err, c.followed)
				}
				if !c.followed && other.hits.Load()+plain.hits.Load() != before {
					t.Error("refused hop was still sent")
				}
			})
		}
	}
}
