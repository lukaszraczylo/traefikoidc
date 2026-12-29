package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// One external source flooding the login gate is throttled per source (429 with Retry-After) and
// cannot drain the shared limiter. Internal and loopback sources are exempt.
func TestR185_ExternalSourceIsThrottled(t *testing.T) {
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
		req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("X-Forwarded-For", "8.8.8.8") // spoofed header
		oidc.ServeHTTP(rw, req)
		if rw.Code == http.StatusTooManyRequests {
			throttled = true
			if rr := rw.Header().Get("Retry-After"); rr == "" {
				t.Errorf("429 must carry Retry-After; got none")
			}
			break
		}
	}
	if !throttled {
		t.Fatalf("external source performing repeated auth events was never throttled (no 429)")
	}
}

// Internal and loopback sources are never throttled.
func TestR185_InternalSourceNeverThrottled(t *testing.T) {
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
		perSourceLimiter:             newPerSourceAuthLimiter(2),
	}
	close(oidc.initComplete)

	for _, src := range []string{"127.0.0.1", "10.1.2.3", "::1", "169.254.1.1"} {
		for i := 0; i < 10; i++ {
			rw := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/callback?state=s&code=c", nil)
			req.Header.Set("Accept", "text/html")
			// Keyed on RemoteAddr, never X-Forwarded-For. IPv6 needs brackets for SplitHostPort.
			if strings.Contains(src, ":") {
				req.RemoteAddr = "[" + src + "]:54321"
			} else {
				req.RemoteAddr = src + ":54321"
			}
			oidc.ServeHTTP(rw, req)
			if rw.Code == http.StatusTooManyRequests {
				t.Fatalf("internal source %s must not be throttled; got 429", src)
			}
		}
	}
}
