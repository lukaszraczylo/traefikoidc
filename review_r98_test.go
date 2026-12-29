package traefikoidc

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// An ID token without iat: logout invalidation falls back to the session's created_at, not now, or
// the session survives logout.
func TestSessionCreatedAtForInvalidationFallsBackToSessionCreatedAt(t *testing.T) {
	sm := createTestSessionManager(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer s.returnToPoolSafely()
	s.mainSession.Values["created_at"] = time.Now().Add(-time.Hour).Unix()

	mockCache := &mockCacheInterface{data: make(map[string]interface{})}
	oidc := &TraefikOidc{
		logger:                   NewLogger("debug"),
		sessionInvalidationCache: mockCache,
	}
	if err := oidc.invalidateSession("", "user@example.com"); err != nil {
		t.Fatalf("invalidate: %v", err)
	}

	// sub and sid, no iat
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user@example.com","sid":"session123"}`))
	sig := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	idToken := header + "." + payload + "." + sig

	sid, sub, _ := oidc.extractSessionInfo(idToken)
	createdAt := oidc.sessionCreatedAtForInvalidation(idToken, s)

	// Must be the session's created_at (1h ago).
	if time.Since(createdAt) < 30*time.Minute {
		t.Fatalf("session created-at must fall back to the session's real value (1h ago), got recent time %v", createdAt)
	}
	if !oidc.isSessionInvalidated(sid, sub, createdAt) {
		t.Fatalf("session with missing iat must be invalidated by logout; fallback now lets it survive")
	}
}
