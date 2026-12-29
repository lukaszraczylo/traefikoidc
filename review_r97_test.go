package traefikoidc

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The refresh token issued_at survives combined-cookie storage, or maxRefreshTokenAge is silently
// disabled.
func TestCombinedRoundTripPreservesRefreshIssuedAt(t *testing.T) {
	sm := createTestSessionManager(t)

	req0 := httptest.NewRequest(http.MethodGet, "/", nil)
	s, err := sm.GetSession(req0)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	s.useCombinedStorage = true // combined path
	s.SetRefreshToken("test-refresh-token-123")
	issuedAt := s.GetRefreshTokenIssuedAt()
	if issuedAt.IsZero() {
		t.Fatalf("precondition: refresh token should have a non-zero issued_at")
	}

	rec := httptest.NewRecorder()
	if err := s.Save(req0, rec); err != nil {
		t.Fatalf("save combined session: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	s2, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	defer s2.returnToPoolSafely()

	if got := s2.GetRefreshTokenIssuedAt(); got.Unix() != issuedAt.Unix() {
		t.Fatalf("refresh issued_at lost after combined round-trip: want %d, got %d", issuedAt.Unix(), got.Unix())
	}
	if s2.GetRefreshToken() != "test-refresh-token-123" {
		t.Fatalf("refresh token value not preserved in combined round-trip")
	}
}

// A payload over 10 combined chunks falls back to the per-token format.
func TestSaveCombined_OverflowFallsBackToLegacy(t *testing.T) {
	sm := createTestSessionManager(t)

	// Under SetRefreshToken's 50KB cap and the JWT read limits, but too incompressible for
	// combined storage (14KB).
	payload := make([]byte, 17*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand: %v", err)
	}
	bigToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123")) // 26-char signature, at least 10 required
	if len(bigToken) > 50*1024 {
		t.Fatalf("precondition: token must be under the 50KB SetRefreshToken cap, got %d", len(bigToken))
	}

	req0 := httptest.NewRequest(http.MethodGet, "/", nil)
	s, err := sm.GetSession(req0)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	s.useCombinedStorage = true // combined path
	s.SetRefreshToken(bigToken)
	if s.GetRefreshToken() != bigToken {
		t.Fatalf("precondition: SetRefreshToken must have stored the large token")
	}

	rec := httptest.NewRecorder()
	if err := s.Save(req0, rec); err != nil {
		t.Fatalf("Save with oversized combined payload must fall back to legacy, got error: %v", err)
	}
	if len(rec.Result().Cookies()) == 0 {
		t.Fatalf("Save should still persist cookies (legacy fallback), got none")
	}
}

// Name-based discovery endpoints (localhost, metadata and internal hostnames) are SSRF-guarded
// like IP literals.
func TestValidateDiscoveredEndpoint_RejectsDangerousHostnames(t *testing.T) {
	oidc := &TraefikOidc{}

	bad := []string{
		"https://metadata.google.internal/jwks",
		"http://localhost:3000/jwks",
	}
	for _, url := range bad {
		if err := oidc.validateDiscoveredEndpoint(url, false); err == nil {
			t.Errorf("expected SSRF rejection for %q, got nil", url)
		}
	}

	// A public hostname passes.
	if err := oidc.validateDiscoveredEndpoint("https://login.example.com/oauth2/token", false); err != nil {
		t.Fatalf("expected public hostname to be accepted, got %v", err)
	}
}
