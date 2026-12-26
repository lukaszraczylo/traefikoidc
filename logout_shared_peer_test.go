package traefikoidc

import (
	"fmt"
	"net/http"
	"testing"
)

// Without a client address to trust, one peer (a load balancer) can stand for
// every user, so only the total cap may refuse a front-channel logout.
func TestFrontchannelLogout_PerSourceCapNeedsAClientAddress(t *testing.T) {
	const peer = "10.0.0.1:1000"
	cases := []struct {
		name    string
		proxies []string
		xff     string
		want    int // the status after one source used its own cap
	}{
		{"no trusted proxies", nil, "", http.StatusOK},
		{"peer outside the trusted proxies", []string{"192.0.2.0/24"}, "", http.StatusServiceUnavailable},
		{"trusted proxy without the client header", []string{"10.0.0.0/8"}, "", http.StatusOK},
		{"trusted proxy names the client", []string{"10.0.0.0/8"}, "203.0.113.9", http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := newFairnessOIDC(t, c.proxies)
			for i := 0; i < maxFrontchannelMarkersPerSource; i++ {
				if code := frontchannelGET(t, o, fmt.Sprintf("s-%d", i), peer, c.xff); code != http.StatusOK {
					t.Fatalf("logout %d: status %d", i, code)
				}
			}
			if code := frontchannelGET(t, o, "victim", peer, c.xff); code != c.want {
				t.Errorf("status %d, want %d", code, c.want)
			}
		})
	}
}

func TestFrontchannelLogout_TotalCapWithoutTrustedProxies(t *testing.T) {
	o := newFairnessOIDC(t, nil)
	for i := 0; i < maxFrontchannelMarkers; i++ {
		if code := frontchannelGET(t, o, fmt.Sprintf("s-%d", i), "10.0.0.1:1000", ""); code != http.StatusOK {
			t.Fatalf("logout %d: status %d", i, code)
		}
	}
	if code := frontchannelGET(t, o, "over", "198.51.100.1:1000", ""); code != http.StatusServiceUnavailable {
		t.Errorf("status %d over the total cap, want 503", code)
	}
}
