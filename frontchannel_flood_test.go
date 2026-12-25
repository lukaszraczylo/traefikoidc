package traefikoidc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func frontchannelRequest(s secPlugin, sid, remote string, jar secJar) int {
	q := url.Values{"iss": {s.issuerURL}, "sid": {sid}}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/fclogout?"+q.Encode(), nil)
	req.RemoteAddr = remote
	for _, c := range jar {
		if c.MaxAge >= 0 && c.Value != "" {
			req.AddCookie(c)
		}
	}
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	return rr.Code
}

func floodAddr(i int) string { return fmt.Sprintf("11.%d.%d.1:4000", i/256, i%256) }

func newFrontchannelPlugin(t *testing.T, p *secIdP) secPlugin {
	t.Helper()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	ResetUniversalCacheManagerForTesting()
	return newSecPlugin(t, p, func(c *Config) {
		c.EnableFrontchannelLogout = true
		c.FrontchannelLogoutURL = "/fclogout"
	})
}

func TestFrontchannelFloodCannotFlushAnotherUsersLogout(t *testing.T) {
	p := newSecIdP(t)
	s := newFrontchannelPlugin(t, p)
	jar := s.login(t, p, nil)
	if code := frontchannelRequest(s, "SID-"+p.user, "198.51.100.1:1000", nil); code != http.StatusOK {
		t.Fatalf("front-channel logout: %d", code)
	}
	for i := 0; i < maxFrontchannelMarkers+10; i++ {
		frontchannelRequest(s, fmt.Sprintf("flood-%d", i), floodAddr(i), nil)
	}
	if r, hit := s.do(http.MethodGet, "/app", jar.clone(), secHTML); hit {
		t.Fatalf("logged-out session served after flood: status %d", r.Code)
	}
}

// A browser that sends its session cookie proves the logout, so a flood of
// anonymous requests cannot block it.
func TestFrontchannelLogoutWithSessionCookieWorksDuringFlood(t *testing.T) {
	p := newSecIdP(t)
	s := newFrontchannelPlugin(t, p)
	jar := s.login(t, p, nil)
	refused := 0
	for i := 0; i < maxFrontchannelMarkers+10; i++ {
		if frontchannelRequest(s, fmt.Sprintf("flood-%d", i), floodAddr(i), nil) == http.StatusServiceUnavailable {
			refused++
		}
	}
	if refused != 10 {
		t.Errorf("anonymous requests over the limit refused = %d, want 10", refused)
	}
	if code := frontchannelRequest(s, "SID-"+p.user, "198.51.100.1:1000", jar); code != http.StatusOK {
		t.Fatalf("front-channel logout with session cookie: %d", code)
	}
	if r, hit := s.do(http.MethodGet, "/app", jar.clone(), secHTML); hit {
		t.Fatalf("logged-out session served: status %d", r.Code)
	}
}
