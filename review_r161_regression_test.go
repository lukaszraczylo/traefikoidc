package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A missing or wrong nonce is a client-side integrity failure and returns 400, like state and
// CSRF.
func TestR161_NonceFailureReturns400(t *testing.T) {
	logger := NewLogger("error")
	sm, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		0,
		logger,
	)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	oidc := &TraefikOidc{
		logger:              logger,
		sessionManager:      sm,
		enablePKCE:          false,
		userIdentifierClaim: "email",
		authURL:             "https://auth.example.com/authorize",
	}

	// The session nonce is empty, so this hits the nonce-missing branch.
	oidc.tokenExchanger = &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  "access-token-value",
			RefreshToken: "refresh-token-value",
			IDToken:      "header.payload.signature",
			ExpiresIn:    3600,
		},
	}
	oidc.tokenVerifier = &EnhancedMockTokenVerifier{Err: nil}
	oidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
		return map[string]interface{}{
			"sub":   "1234567890",
			"email": "test@example.com",
			"nonce": "some-nonce",
		}, nil
	}

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()
	session, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	session.SetCSRF(csrfToken)
	// no SetNonce
	if err := session.Save(req, rw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, c := range rw.Result().Cookies() {
		req2.AddCookie(c)
	}
	rw2 := httptest.NewRecorder()
	oidc.handleCallback(rw2, req2, "https://example.com/callback")

	if rw2.Code != http.StatusBadRequest {
		t.Fatalf("nonce failure must return 400 (client-side integrity), got %d", rw2.Code)
	}
}
