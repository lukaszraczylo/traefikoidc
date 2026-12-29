package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Per-source rate limiting must key and classify on RemoteAddr, never X-Forwarded-For: an attacker
// sending X-Forwarded-For: 127.0.0.1 would be treated as internal and never throttled.
func TestPerSourceRateLimit_XFFSpoofDoesNotBypassThrottle(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("error"),
		initComplete:                 make(chan struct{}),
		sessionManager:               createTestSessionManager(t),
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		redirURLPath:                 "/callback",
		issuerURL:                    "https://provider.example.com",
		perSourceLimiter:             newPerSourceAuthLimiter(2), // burst 2 / min
	}
	close(oidc.initComplete)

	var throttled bool
	for i := 0; i < 6; i++ {
		rw := httptest.NewRecorder()
		// httptest sets RemoteAddr to 192.0.2.1, an external address; X-Forwarded-For spoofs
		// loopback.
		req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		oidc.ServeHTTP(rw, req)
		if rw.Code == http.StatusTooManyRequests {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatalf("external source spoofing X-Forwarded-For: 127.0.0.1 was never throttled (XFF-spoofed loopback bypassed PerSourceLoginRateLimit)")
	}
}

// sourceIP() derives the address from RemoteAddr only.
func TestSourceIP_IgnoresXForwardedFor(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/callback", nil)
	req.RemoteAddr = "203.0.113.7:54321" // RFC 5737 TEST-NET-3, external
	req.Header.Set("X-Forwarded-For", "127.0.0.1")

	got := sourceIP(req)
	if got != "203.0.113.7" {
		t.Fatalf("sourceIP = %q, want RemoteAddr-derived %q (X-Forwarded-For must be ignored)", got, "203.0.113.7")
	}
}
