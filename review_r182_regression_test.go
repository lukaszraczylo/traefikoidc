package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The OIDC callback accepts GET only: other methods get 405 and no-store, and consume no one-time
// state.
func TestR182_CallbackRejectsNonGetMethod(t *testing.T) {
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
	}
	close(oidc.initComplete)

	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/callback", nil)
	req.Header.Set("Accept", "text/html")

	oidc.ServeHTTP(rw, req)

	if rw.Code != http.StatusMethodNotAllowed {
		t.Fatalf("callback with method POST: got status %d, want 405", rw.Code)
	}
	if cc := rw.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("callback 405 must be no-store; got %q", cc)
	}
	if loc := rw.Header().Get("Location"); loc != "" {
		t.Errorf("405 must not emit a redirect Location; got %q", loc)
	}
}

// A GET passes the method gate and returns 400 for the missing CSRF.
func TestR182_GetCallbackNotRejectedByMethodGate(t *testing.T) {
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
	}
	close(oidc.initComplete)

	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/callback?state=x&code=y", nil)
	req.Header.Set("Accept", "text/html")

	oidc.ServeHTTP(rw, req)

	if rw.Code == http.StatusMethodNotAllowed {
		t.Fatalf("GET callback must not be rejected by the method gate; got 405")
	}
}
