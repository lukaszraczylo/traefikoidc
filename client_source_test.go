package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newSourceReq(remote string, xff ...string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remote
	for _, v := range xff {
		req.Header.Add("X-Forwarded-For", v)
	}
	return req
}

func mustTrustedProxies(t *testing.T, entries ...string) *trustedProxySet {
	t.Helper()
	set, err := parseTrustedProxies(entries)
	if err != nil {
		t.Fatalf("parseTrustedProxies(%v): %v", entries, err)
	}
	return set
}

func TestParseTrustedProxies(t *testing.T) {
	tests := []struct {
		name    string
		entries []string
		wantNil bool
		wantErr bool
	}{
		{name: "empty", entries: nil, wantNil: true},
		{name: "blank entries", entries: []string{" ", ""}, wantNil: true},
		{name: "cidr and ip", entries: []string{"10.0.0.0/8", "192.0.2.7", "2001:db8::1"}},
		{name: "bad ip", entries: []string{"10.0.0.300"}, wantErr: true},
		{name: "bad cidr", entries: []string{"10.0.0.0/33"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set, err := parseTrustedProxies(tt.entries)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && (set == nil) != tt.wantNil {
				t.Fatalf("set nil = %v, want %v", set == nil, tt.wantNil)
			}
		})
	}
}

func TestResolveClientSource(t *testing.T) {
	proxies := mustTrustedProxies(t, "10.0.0.0/8", "2001:db8:ffff::/48")
	tests := []struct {
		name      string
		proxies   *trustedProxySet
		remote    string
		xff       []string
		wantIP    string
		wantProxy bool
	}{
		{name: "no proxies ignores XFF (FIX-11)", proxies: nil, remote: "10.1.1.1:443", xff: []string{"203.0.113.9"}, wantIP: "10.1.1.1"},
		{name: "untrusted peer XFF ignored", proxies: proxies, remote: "198.51.100.5:1", xff: []string{"127.0.0.1"}, wantIP: "198.51.100.5"},
		{name: "trusted peer resolves client", proxies: proxies, remote: "10.1.1.1:443", xff: []string{"203.0.113.9"}, wantIP: "203.0.113.9"},
		{name: "rightmost untrusted wins over spoofed left", proxies: proxies, remote: "10.1.1.1:443", xff: []string{"1.2.3.4, 203.0.113.9, 10.2.2.2"}, wantIP: "203.0.113.9"},
		{name: "multiple headers concatenate", proxies: proxies, remote: "10.1.1.1:443", xff: []string{"1.2.3.4", "203.0.113.9"}, wantIP: "203.0.113.9"},
		{name: "proxy with no hops is proxy", proxies: proxies, remote: "10.1.1.1:443", wantIP: "10.1.1.1", wantProxy: true},
		{name: "all hops trusted returns leftmost proxy", proxies: proxies, remote: "10.1.1.1:443", xff: []string{"10.3.3.3"}, wantIP: "10.3.3.3", wantProxy: true},
		{name: "garbage hop stops at last trusted", proxies: proxies, remote: "10.1.1.1:443", xff: []string{"203.0.113.9, not-an-ip"}, wantIP: "10.1.1.1", wantProxy: true},
		{name: "ipv6 trusted peer", proxies: proxies, remote: "[2001:db8:ffff::1]:443", xff: []string{"2001:db8:1::5"}, wantIP: "2001:db8:1::5"},
		{name: "unparseable remote", proxies: proxies, remote: "nonsense", wantIP: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, isProxy := resolveClientSource(newSourceReq(tt.remote, tt.xff...), tt.proxies)
			if ip != tt.wantIP || isProxy != tt.wantProxy {
				t.Fatalf("got (%q, %v), want (%q, %v)", ip, isProxy, tt.wantIP, tt.wantProxy)
			}
		})
	}
}

func TestResolveClientSourceBoundsHops(t *testing.T) {
	proxies := mustTrustedProxies(t, "10.0.0.0/8")
	hops := make([]string, 0, 1000)
	hops = append(hops, "203.0.113.9")
	for i := 0; i < 999; i++ {
		hops = append(hops, "10.0.0.1")
	}
	ip, isProxy := resolveClientSource(newSourceReq("10.1.1.1:1", strings.Join(hops, ",")), proxies)
	// The real client sits beyond maxForwardedHops trusted hops, so the walk
	// stops at the oldest examined trusted hop instead of reading all 1000.
	if ip != "10.0.0.1" || !isProxy {
		t.Fatalf("got (%q, %v), want (10.0.0.1, true)", ip, isProxy)
	}
}

// Finding 8: behind a trusted proxy, every client used to share the proxy's
// never-throttled internal source. With trustedProxies each client is keyed
// and throttled on its own address.
func TestPerSourceLimiterTrustedProxiesThrottlesRealClient(t *testing.T) {
	l := newPerSourceAuthLimiter(2).withTrustedProxies(mustTrustedProxies(t, "10.0.0.0/8"))
	attacker := newSourceReq("10.1.1.1:443", "203.0.113.9")
	for i := 0; i < 2; i++ {
		if !l.allow(attacker) {
			t.Fatalf("request %d unexpectedly throttled", i)
		}
	}
	if l.allow(attacker) {
		t.Fatal("third request from the same forwarded client was not throttled")
	}
	if !l.allow(newSourceReq("10.1.1.1:443", "198.51.100.7")) {
		t.Fatal("a different forwarded client shared the attacker's bucket")
	}
}

func TestPerSourceLimiterTrustedProxiesThrottlesInternalClient(t *testing.T) {
	l := newPerSourceAuthLimiter(1).withTrustedProxies(mustTrustedProxies(t, "10.0.0.1"))
	internal := newSourceReq("192.168.5.5:1")
	if !l.allow(internal) {
		t.Fatal("first internal request throttled")
	}
	if l.allow(internal) {
		t.Fatal("internal source still exempt although trustedProxies is set")
	}
}

func TestPerSourceLimiterTrustedProxyWithoutHopsExempt(t *testing.T) {
	l := newPerSourceAuthLimiter(1).withTrustedProxies(mustTrustedProxies(t, "10.0.0.1"))
	proxyOnly := newSourceReq("10.0.0.1:1")
	for i := 0; i < 5; i++ {
		if !l.allow(proxyOnly) {
			t.Fatalf("trusted proxy request %d throttled", i)
		}
	}
}

func TestPerSourceLimiterDefaultKeepsInternalExemption(t *testing.T) {
	l := newPerSourceAuthLimiter(1)
	internal := newSourceReq("10.1.1.1:1", "203.0.113.9")
	for i := 0; i < 5; i++ {
		if !l.allow(internal) {
			t.Fatalf("default limiter throttled internal request %d", i)
		}
	}
}

func TestWithTrustedProxiesNilLimiter(t *testing.T) {
	var l *perSourceAuthLimiter
	if l.withTrustedProxies(mustTrustedProxies(t, "10.0.0.1")) != nil {
		t.Fatal("disabled limiter became non-nil")
	}
}

// Finding 10: with trustedProxies the bearer penalty-box key is the forwarded
// client, so one client behind a shared proxy no longer locks out the rest.
func TestBearerSourceKey(t *testing.T) {
	legacy := &TraefikOidc{}
	req := newSourceReq("10.1.1.1:443", "203.0.113.9")
	if got, want := legacy.bearerSourceKey(req), clientIPForBearer(req); got != want {
		t.Fatalf("legacy key = %q, want %q", got, want)
	}
	withProxies := &TraefikOidc{trustedProxies: mustTrustedProxies(t, "10.0.0.0/8")}
	if got := withProxies.bearerSourceKey(req); got != "203.0.113.9" {
		t.Fatalf("proxied key = %q, want 203.0.113.9", got)
	}
	v6 := newSourceReq("10.1.1.1:443", "2001:db8:1:2::5")
	if got := withProxies.bearerSourceKey(v6); got != "2001:db8:1:2::/64" {
		t.Fatalf("proxied v6 key = %q, want /64 bucket", got)
	}
}

func TestConfigValidateRejectsBadTrustedProxies(t *testing.T) {
	c := CreateConfig()
	c.ProviderURL = "https://idp.example.com"
	c.TrustedProxies = []string{"not-a-cidr/99"}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "trustedProxies") {
		t.Fatalf("Validate() = %v, want trustedProxies error", err)
	}
}
