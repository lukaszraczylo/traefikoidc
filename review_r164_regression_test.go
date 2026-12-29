package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A 503 for pending DCR must leave the session untouched: no re-seed, no Set-Cookie.
func TestR164_DcrPendingDoesNotReseedSession(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		0,
		GetSingletonNoOpLogger(),
	)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sessionManager.Shutdown()

	ts.tOidc.sessionManager = sessionManager
	ts.tOidc.issuerURL = "https://auth.example.com"
	ts.tOidc.clientID = "" // DCR pending
	ts.tOidc.scopes = []string{"openid", "email"}
	ts.tOidc.dcrConfig = &DynamicClientRegistrationConfig{Enabled: true}

	req := httptest.NewRequest(http.MethodGet, "https://example.com/protected", nil)
	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	defer session.returnToPoolSafely()

	// Must survive.
	session.SetCSRF("should-survive")
	session.SetAccessToken("some-existing-token")

	rw := httptest.NewRecorder()
	ts.tOidc.defaultInitiateAuthentication(rw, req, session, "https://example.com/callback")

	if rw.Code != http.StatusServiceUnavailable {
		t.Fatalf("pending DCR should answer 503, got %d", rw.Code)
	}
	if got := session.GetCSRF(); got != "should-survive" {
		t.Fatalf("pending DCR must not re-seed the session CSRF: want %q, got %q", "should-survive", got)
	}
	// No cookies on a 503.
	if n := len(rw.Header().Values("Set-Cookie")); n != 0 {
		t.Fatalf("pending DCR must not persist a re-seeded session (got %d Set-Cookie)", n)
	}
}
