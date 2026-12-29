package traefikoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// An exhausted rate limiter during the callback answers 429, not 500, without Retry-After: the
// one-time state is gone, so the user restarts login.
func TestR179_CallbackRateLimitReturns429(t *testing.T) {
	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		time.Hour,
		NewLogger("error"),
	)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sessionManager.Shutdown()

	oidc := &TraefikOidc{
		logger:              NewLogger("error"),
		enablePKCE:          false,
		userIdentifierClaim: "email",
		authURL:             "https://auth.example.com/authorize",
		sessionManager:      sessionManager,
		tokenVerifier:       nil, // set to self below, so verification hits the limiter
	}
	oidc.tokenVerifier = oidc
	// Burst 0 denies every Allow().
	oidc.limiter = rate.NewLimiter(rate.Every(time.Hour), 0)

	// The exchange succeeds; the limit applies at verification.
	ts := NewTestSuite(t)
	ts.Setup()
	idToken, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss": "https://test-issuer.com",
		"aud": "test-client-id",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"sub": "test-subject",
	})
	if err != nil {
		t.Fatalf("createTestJWT: %v", err)
	}
	// The limiter is charged only for a token that verifies.
	oidc.jwkCache, oidc.jwksURL, oidc.tokenCache = ts.tOidc.jwkCache, ts.tOidc.jwksURL, ts.tOidc.tokenCache
	oidc.issuerURL, oidc.clientID, oidc.audience = "https://test-issuer.com", "test-client-id", "test-client-id"

	oidc.tokenExchanger = &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{AccessToken: "at", IDToken: idToken},
	}

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	session.SetCSRF(csrfToken)
	session.SetNonce("test-nonce")
	if err = session.Save(req, rw); err != nil {
		t.Fatalf("Save session: %v", err)
	}
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	oidc.handleCallback(rw2, req2, "https://example.com/callback")

	if rw2.Code != http.StatusTooManyRequests {
		t.Fatalf("handleCallback under rate limit: got status %d, want 429", rw2.Code)
	}
	if got := rw2.Header().Get("Retry-After"); got != "" {
		t.Fatalf("handleCallback under rate limit must not send Retry-After (FIX-32), got %q", got)
	}
}

// A recovered handler panic answers 500 with Cache-Control: no-store.
func TestR179_PanicRecoverySetsNoStore(t *testing.T) {
	oidc := &TraefikOidc{
		logger: NewLogger("error"),
		securityHeadersApplier: func(_ http.ResponseWriter, _ *http.Request) {
			panic("boom")
		},
	}

	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	oidc.ServeHTTP(rw, req)

	if rw.Code != http.StatusInternalServerError {
		t.Fatalf("panicked handler: got status %d, want 500", rw.Code)
	}
	if got := rw.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("recovered 500 must set Cache-Control: no-store, got %q", got)
	}
}

var _ = context.Background
