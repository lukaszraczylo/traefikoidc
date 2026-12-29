package traefikoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// JWT.Verify does no replay detection, even when called without skipReplayCheck.
func TestJWTVerify_PerformsNoReplayDetection(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss": "https://test-issuer.com",
		"aud": "test-client-id",
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"sub": "test-subject",
		"jti": "fix17-no-replay-jti",
	})
	if err != nil {
		t.Fatalf("createTestJWT: %v", err)
	}

	first, err := parseJWT(token)
	if err != nil {
		t.Fatalf("parseJWT (first): %v", err)
	}
	if err := first.Verify("https://test-issuer.com", "test-client-id"); err != nil {
		t.Fatalf("first Verify call should succeed, got: %v", err)
	}

	second, err := parseJWT(token)
	if err != nil {
		t.Fatalf("parseJWT (second): %v", err)
	}
	if err := second.Verify("https://test-issuer.com", "test-client-id"); err != nil {
		t.Fatalf("Verify must not perform replay detection on a repeated jti (FIX-17), got: %v", err)
	}
}

// verifyTokenWithOpts accepts a valid token repeatedly; jti revocation still applies through
// tokenBlacklist.
func TestVerifyTokenWithOpts_ProductionPathUnaffectedByReplayRemoval(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	const kid = "fix17-kid"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJWKS(t, w, kid, &key.PublicKey)
	}))
	defer srv.Close()

	now := time.Now()
	const jti = "fix17-repeat-presentation-jti"
	claims := map[string]any{
		"iss": "https://fix17-issuer.example.com",
		"sub": "user-1",
		"aud": "fix17-audience",
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Add(-time.Minute).Unix(),
		"jti": jti,
	}
	token := signRSAJWTForTest(t, key, kid, claims)

	oidc := &TraefikOidc{
		jwkCache:               NewJWKCache(),
		jwksURL:                srv.URL,
		issuerURL:              "https://fix17-issuer.example.com",
		audience:               "fix17-audience",
		clientID:               "fix17-client",
		httpClient:             http.DefaultClient,
		limiter:                rate.NewLimiter(rate.Inf, 1),
		suppressDiagnosticLogs: true,
		tokenCache:             NewTokenCache(),
		tokenBlacklist:         NewCache(),
	}

	if err := oidc.VerifyToken(token); err != nil {
		t.Fatalf("first VerifyToken: %v", err)
	}
	if blacklisted, exists := oidc.tokenBlacklist.Get(jti); exists && blacklisted != nil {
		t.Error("VerifyToken must not self-record the jti into the per-instance tokenBlacklist")
	}
	// The session token is verified on every request.
	if err := oidc.VerifyToken(token); err != nil {
		t.Errorf("re-presentation of the same valid token should succeed, got: %v", err)
	}
}
