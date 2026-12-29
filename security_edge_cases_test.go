package traefikoidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// An RS256 token re-labeled HS256 must be rejected (algorithm confusion).
func TestJWTAlgorithmConfusionAttack(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	validRS256JWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create valid RS256 JWT: %v", err)
	}

	parts := strings.Split(validRS256JWT, ".")
	if len(parts) != 3 {
		t.Fatalf("Invalid JWT format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("Failed to decode header: %v", err)
	}

	var header map[string]interface{}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("Failed to unmarshal header: %v", err)
	}

	header["alg"] = "HS256"
	modifiedHeaderBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("Failed to marshal modified header: %v", err)
	}

	modifiedHeader := base64.RawURLEncoding.EncodeToString(modifiedHeaderBytes)

	manipulatedJWT := modifiedHeader + "." + parts[1] + "." + parts[2]

	err = ts.tOidc.VerifyToken(manipulatedJWT)

	if err == nil {
		t.Errorf("Algorithm confusion attack succeeded - token with HS256 algorithm was incorrectly verified")
	} else {
		if !strings.Contains(err.Error(), "unsupported algorithm") {
			t.Errorf("Expected unsupported algorithm error, but got: %v", err)
		}
	}
}

// alg "none" with no signature must be rejected.
func TestJWTNoneAlgorithmAttack(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	validJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create valid JWT: %v", err)
	}

	parts := strings.Split(validJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("Invalid JWT format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("Failed to decode header: %v", err)
	}

	var header map[string]interface{}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("Failed to unmarshal header: %v", err)
	}

	header["alg"] = "none"
	modifiedHeaderBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("Failed to marshal modified header: %v", err)
	}

	modifiedHeader := base64.RawURLEncoding.EncodeToString(modifiedHeaderBytes)

	manipulatedJWT := modifiedHeader + "." + parts[1] + "."

	err = ts.tOidc.VerifyToken(manipulatedJWT)

	if err == nil {
		t.Errorf("None algorithm attack succeeded - token with 'none' algorithm was incorrectly verified")
	} else {
		if !strings.Contains(err.Error(), "unsupported algorithm") {
			t.Errorf("Expected unsupported algorithm error, but got: %v", err)
		}
	}
}

// A modified payload with the original signature must fail verification.
func TestJWTTokenTampering(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	validJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create valid JWT: %v", err)
	}

	parts := strings.Split(validJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("Invalid JWT format")
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("Failed to decode claims: %v", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("Failed to unmarshal claims: %v", err)
	}

	claims["email"] = "admin@example.com"
	modifiedClaimsBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("Failed to marshal modified claims: %v", err)
	}

	modifiedClaims := base64.RawURLEncoding.EncodeToString(modifiedClaimsBytes)

	manipulatedJWT := parts[0] + "." + modifiedClaims + "." + parts[2]

	err = ts.tOidc.VerifyToken(manipulatedJWT)

	if err == nil {
		t.Errorf("Token tampering attack succeeded - modified token was incorrectly verified")
	} else {
		if !strings.Contains(strings.ToLower(err.Error()), "signature") &&
			!strings.Contains(strings.ToLower(err.Error()), "verify") {
			t.Errorf("Expected signature verification error, but got: %v", err)
		}
	}
}

// An expired token is rejected.
func TestJWTExpiredToken(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	expiredJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(-1 * time.Hour).Unix()), // expired
		"iat":   float64(time.Now().Add(-2 * time.Hour).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create expired JWT: %v", err)
	}

	err = ts.tOidc.VerifyToken(expiredJWT)

	if err == nil {
		t.Errorf("Expired token was incorrectly verified")
	} else {
		if !strings.Contains(err.Error(), "expired") {
			t.Errorf("Expected token expiration error, but got: %v", err)
		}
	}
}

// A token with a future iat is rejected.
func TestJWTFutureToken(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	futureJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(2 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(1 * time.Hour).Unix()), // future iat
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create future JWT: %v", err)
	}

	err = ts.tOidc.VerifyToken(futureJWT)

	if err == nil {
		t.Errorf("Future-issued token was incorrectly verified")
	} else {
		if !strings.Contains(err.Error(), "used before issued") {
			t.Errorf("Expected token issuance time error, but got: %v", err)
		}
	}
}

// VerifyToken must not record a token's jti in tokenBlacklist (a token cache eviction would report
// replay), and Verify tracks no jti itself.
func TestJWTReplayAttack(t *testing.T) {
	tc := newTestCleanup(t)

	logger := NewLogger("debug")
	tokenBlacklist := tc.addCache(NewCache())
	tokenCache := tc.addTokenCache(NewTokenCache())

	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	rsaPublicKey := &rsaPrivateKey.PublicKey

	jwk := JWK{
		Kty: "RSA",
		Kid: "test-key-id",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(rsaPublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}), // 65537 in bytes
	}
	jwks := &JWKSet{
		Keys: []JWK{jwk},
	}

	mockJWKCache := &MockJWKCache{
		JWKS: jwks,
		Err:  nil,
	}

	fixedJTI := "fixed-test-jti-for-replay-" + generateRandomString(8)

	replayJWT, err := createTestJWT(rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   fixedJTI, // fixed jti
	})
	if err != nil {
		t.Fatalf("Failed to create JWT for replay test: %v", err)
	}

	tOidc := &TraefikOidc{
		issuerURL:          "https://test-issuer.com",
		clientID:           "test-client-id",
		audience:           "test-client-id",
		clientSecret:       "test-client-secret",
		jwkCache:           mockJWKCache,
		jwksURL:            "https://test-jwks-url.com",
		tokenBlacklist:     tokenBlacklist,
		tokenCache:         tokenCache,
		limiter:            rate.NewLimiter(rate.Every(time.Second), 10),
		logger:             logger,
		allowedUserDomains: map[string]struct{}{"example.com": {}},
		excludedURLs:       map[string]struct{}{"/favicon": {}},
		httpClient:         &http.Client{},
		extractClaimsFunc:  extractClaims,
	}

	tOidc.jwtVerifier = tOidc
	tOidc.tokenVerifier = tOidc

	err = tOidc.VerifyToken(replayJWT)
	if err != nil {
		t.Fatalf("First verification of token failed unexpectedly: %v", err)
	}

	if blacklisted, exists := tOidc.tokenBlacklist.Get(fixedJTI); exists && blacklisted != nil {
		t.Errorf("per-instance tokenBlacklist must not self-record the JTI (would cause false replay after cache eviction)")
	}

	// jwt.Verify does no replay detection: a repeated jti is accepted.
	replayed, err := parseJWT(replayJWT)
	if err != nil {
		t.Fatalf("failed to parse replayed JWT: %v", err)
	}
	if err := replayed.Verify("https://test-issuer.com", "test-client-id"); err != nil {
		t.Fatalf("first direct Verify call should succeed, got: %v", err)
	}
	if err := replayed.Verify("https://test-issuer.com", "test-client-id"); err != nil {
		t.Errorf("Verify must not detect replay on a repeated jti (FIX-17), got: %v", err)
	}
}

// Missing required claims are rejected.
func TestMissingClaims(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	testCases := []struct {
		name          string
		expectedError string
		omittedClaims []string
	}{
		{
			name:          "Missing Issuer",
			omittedClaims: []string{"iss"},
			expectedError: "missing 'iss'",
		},
		{
			name:          "Missing Audience",
			omittedClaims: []string{"aud"},
			expectedError: "missing 'aud'",
		},
		{
			name:          "Missing Expiration",
			omittedClaims: []string{"exp"},
			expectedError: "missing or invalid 'exp'",
		},
		{
			name:          "Missing Subject",
			omittedClaims: []string{"sub"},
			expectedError: "missing or empty 'sub'",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]interface{}{
				"iss":   "https://test-issuer.com",
				"aud":   "test-client-id",
				"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
				"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
				"sub":   "test-subject",
				"email": "user@example.com",
				"jti":   generateRandomString(16),
			}

			for _, claim := range tc.omittedClaims {
				delete(claims, claim)
			}

			invalidJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
			if err != nil {
				t.Fatalf("Failed to create JWT with missing claims: %v", err)
			}

			err = ts.tOidc.VerifyToken(invalidJWT)

			if err == nil {
				t.Errorf("Token with missing %v claim was incorrectly verified", tc.omittedClaims)
			} else {
				if !strings.Contains(err.Error(), tc.expectedError) {
					t.Errorf("Expected error containing '%s', but got: %v", tc.expectedError, err)
				}
			}
		})
	}

	// iat is optional (RFC 7519 4.1.6).
	t.Run("Missing IssuedAt is optional", func(t *testing.T) {
		claims := map[string]interface{}{
			"iss":   "https://test-issuer.com",
			"aud":   "test-client-id",
			"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
			"sub":   "test-subject",
			"email": "user@example.com",
			"jti":   generateRandomString(16),
		}
		validJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
		if err != nil {
			t.Fatalf("Failed to create JWT without iat: %v", err)
		}
		if err := ts.tOidc.VerifyToken(validJWT); err != nil {
			t.Fatalf("token without optional iat should verify, got: %v", err)
		}
	})
}

// An attacker's session cookies must not authenticate a victim's request as the attacker.
func TestSessionFixationAttack(t *testing.T) {
	tc := newTestCleanup(t)

	logger := NewLogger("debug")
	sm, err := NewSessionManager("test-secret-key-that-is-at-least-32-bytes", false, "", "", 0, logger)
	if err != nil {
		t.Fatalf("Failed to create session manager: %v", err)
	}

	req := httptest.NewRequest("GET", "http://example.com/protected", nil)
	resp := httptest.NewRecorder()

	attackerSession, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get attacker session: %v", err)
	}

	attackerSession.SetAuthenticated(true)
	attackerSession.SetUserIdentifier("attacker@evil.com")
	attackerSession.SetIDToken(ValidIDToken)
	attackerSession.SetAccessToken(ValidAccessToken)

	if err := attackerSession.Save(req, resp); err != nil {
		t.Fatalf("Failed to save attacker session: %v", err)
	}

	attackerCookies := resp.Result().Cookies()

	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := sm.GetSession(r)
		if err != nil {
			t.Fatalf("Failed to get session in next handler: %v", err)
		}

		if !session.GetAuthenticated() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		email := session.GetUserIdentifier()
		w.Header().Set("X-User-Email", email)
		w.WriteHeader(http.StatusOK)
	})

	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	rsaPublicKey := &rsaPrivateKey.PublicKey

	jwk := JWK{
		Kty: "RSA",
		Kid: "test-key-id",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(rsaPublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
	}
	jwks := &JWKSet{
		Keys: []JWK{jwk},
	}

	mockJWKCache := &MockJWKCache{
		JWKS: jwks,
		Err:  nil,
	}

	tokenBlacklist := tc.addCache(NewCache())
	tokenCache := tc.addTokenCache(NewTokenCache())
	tOidc := &TraefikOidc{
		next:               nextHandler,
		name:               "test",
		redirURLPath:       "/callback",
		logoutURLPath:      "/callback/logout",
		issuerURL:          "https://test-issuer.com",
		clientID:           "test-client-id",
		audience:           "test-client-id",
		clientSecret:       "test-client-secret",
		jwkCache:           mockJWKCache,
		jwksURL:            "https://test-jwks-url.com",
		tokenBlacklist:     tokenBlacklist,
		tokenCache:         tokenCache,
		limiter:            rate.NewLimiter(rate.Every(time.Second), 10),
		logger:             logger,
		allowedUserDomains: map[string]struct{}{"example.com": {}},
		excludedURLs:       map[string]struct{}{"/favicon": {}},
		httpClient:         &http.Client{},
		initComplete:       make(chan struct{}),
		sessionManager:     sm,
		extractClaimsFunc:  extractClaims,
	}

	tOidc.jwtVerifier = tOidc
	tOidc.tokenVerifier = tOidc

	close(tOidc.initComplete)

	victimReq := httptest.NewRequest("GET", "http://example.com/protected", nil)

	for _, cookie := range attackerCookies {
		victimReq.AddCookie(cookie)
	}

	victimReq.Header.Set("X-Forwarded-Proto", "https")
	victimReq.Header.Set("X-Forwarded-Host", "example.com")

	victimResp := httptest.NewRecorder()

	tOidc.ServeHTTP(victimResp, victimReq)

	// The victim is redirected (302) or refused (401), never authenticated as the attacker.
	if victimResp.Code == http.StatusOK {
		if email := victimResp.Header().Get("X-User-Email"); email == "attacker@evil.com" {
			t.Errorf("Session fixation attack succeeded - victim authenticated as attacker")
		}
	}

	expectedCodes := []int{http.StatusFound, http.StatusUnauthorized, http.StatusForbidden}
	codeFound := false
	for _, code := range expectedCodes {
		if victimResp.Code == code {
			codeFound = true
			break
		}
	}

	if !codeFound {
		t.Errorf("Expected status code to be one of %v, but got %d", expectedCodes, victimResp.Code)
	}
}

// TestCSRFProtection checks that the session keeps the CSRF token; the test itself compares it with
// the request header.
func TestCSRFProtection(t *testing.T) {
	logger := NewLogger("debug")
	sm, err := NewSessionManager("test-secret-key-that-is-at-least-32-bytes", false, "", "", 0, logger)
	if err != nil {
		t.Fatalf("Failed to create session manager: %v", err)
	}

	t.Run("Valid CSRF token", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://example.com/protected", nil)
		resp := httptest.NewRecorder()

		session, err := sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session: %v", err)
		}

		csrfToken := "valid-csrf-token-12345"
		session.SetCSRF(csrfToken)
		if err := session.Save(req, resp); err != nil {
			t.Fatalf("Failed to save session: %v", err)
		}

		cookies := resp.Result().Cookies()

		req = httptest.NewRequest("POST", "http://example.com/protected", nil)
		req.Header.Set("X-CSRF-Token", csrfToken)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}

		session, err = sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session with cookies: %v", err)
		}

		sessionCSRF := session.GetCSRF()
		if sessionCSRF != csrfToken {
			t.Errorf("CSRF token mismatch: expected %s, got %s", csrfToken, sessionCSRF)
		}

		headerCSRF := req.Header.Get("X-CSRF-Token")
		if headerCSRF != sessionCSRF {
			t.Errorf("CSRF validation failed: header token %s != session token %s", headerCSRF, sessionCSRF)
		}
	})

	t.Run("Missing CSRF token", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://example.com/protected", nil)
		resp := httptest.NewRecorder()

		session, err := sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session: %v", err)
		}

		csrfToken := "expected-csrf-token-67890"
		session.SetCSRF(csrfToken)
		if err := session.Save(req, resp); err != nil {
			t.Fatalf("Failed to save session: %v", err)
		}

		cookies := resp.Result().Cookies()

		req = httptest.NewRequest("POST", "http://example.com/protected", nil)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}

		session, err = sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session with cookies: %v", err)
		}

		sessionCSRF := session.GetCSRF()
		headerCSRF := req.Header.Get("X-CSRF-Token")

		if headerCSRF == sessionCSRF && headerCSRF != "" {
			t.Errorf("CSRF protection failed: request without CSRF token was accepted")
		}

		if headerCSRF == "" && sessionCSRF != "" {
			t.Logf("CSRF protection working: missing header token, session has %s", sessionCSRF)
		}
	})

	t.Run("Invalid CSRF token", func(t *testing.T) {
		req := httptest.NewRequest("POST", "http://example.com/protected", nil)
		resp := httptest.NewRecorder()

		session, err := sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session: %v", err)
		}

		csrfToken := "valid-csrf-token-abcdef"
		session.SetCSRF(csrfToken)
		if err := session.Save(req, resp); err != nil {
			t.Fatalf("Failed to save session: %v", err)
		}

		cookies := resp.Result().Cookies()

		req = httptest.NewRequest("POST", "http://example.com/protected", nil)
		req.Header.Set("X-CSRF-Token", "wrong-csrf-token-xyz")
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}

		session, err = sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session with cookies: %v", err)
		}

		sessionCSRF := session.GetCSRF()
		headerCSRF := req.Header.Get("X-CSRF-Token")

		if headerCSRF == sessionCSRF {
			t.Errorf("CSRF protection failed: request with wrong CSRF token was accepted")
		}

		if headerCSRF != sessionCSRF {
			t.Logf("CSRF protection working: header token %s != session token %s", headerCSRF, sessionCSRF)
		}
	})

	t.Run("CSRF token generation", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://example.com/login", nil)
		resp := httptest.NewRecorder()

		session, err := sm.GetSession(req)
		if err != nil {
			t.Fatalf("Failed to get session: %v", err)
		}

		csrfToken := generateRandomString(32)
		if len(csrfToken) != 32 {
			t.Errorf("CSRF token length incorrect: expected 32, got %d", len(csrfToken))
		}

		session.SetCSRF(csrfToken)
		if err := session.Save(req, resp); err != nil {
			t.Fatalf("Failed to save session: %v", err)
		}

		storedToken := session.GetCSRF()
		if storedToken != csrfToken {
			t.Errorf("CSRF token storage failed: expected %s, got %s", csrfToken, storedToken)
		}

		if storedToken == "" {
			t.Error("CSRF token is empty")
		}

		if len(storedToken) < 16 {
			t.Errorf("CSRF token too short: %d characters", len(storedToken))
		}
	})
}

// A blacklisted token fails verification.
func TestTokenBlacklisting(t *testing.T) {
	tc := newTestCleanup(t)

	logger := NewLogger("debug")
	tokenBlacklist := tc.addCache(NewCache())
	tokenCache := tc.addTokenCache(NewTokenCache())

	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}
	rsaPublicKey := &rsaPrivateKey.PublicKey

	jwk := JWK{
		Kty: "RSA",
		Kid: "test-key-id",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(rsaPublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
	}
	jwks := &JWKSet{
		Keys: []JWK{jwk},
	}

	mockJWKCache := &MockJWKCache{
		JWKS: jwks,
		Err:  nil,
	}

	validJWT, err := createTestJWT(rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create valid JWT: %v", err)
	}

	tOidc := &TraefikOidc{
		issuerURL:          "https://test-issuer.com",
		clientID:           "test-client-id",
		audience:           "test-client-id",
		clientSecret:       "test-client-secret",
		jwkCache:           mockJWKCache,
		jwksURL:            "https://test-jwks-url.com",
		tokenBlacklist:     tokenBlacklist,
		tokenCache:         tokenCache,
		limiter:            rate.NewLimiter(rate.Every(time.Second), 10),
		logger:             logger,
		allowedUserDomains: map[string]struct{}{"example.com": {}},
		excludedURLs:       map[string]struct{}{"/favicon": {}},
		httpClient:         &http.Client{},
		extractClaimsFunc:  extractClaims,
	}

	tOidc.jwtVerifier = tOidc
	tOidc.tokenVerifier = tOidc

	err = tOidc.VerifyToken(validJWT)
	if err != nil {
		t.Fatalf("First verification failed unexpectedly: %v", err)
	}

	tOidc.tokenBlacklist.Set(validJWT, true, time.Hour)

	err = tOidc.VerifyToken(validJWT)
	if err == nil {
		t.Errorf("Verification succeeded despite token being blacklisted")
	} else {
		if !strings.Contains(strings.ToLower(err.Error()), "blacklisted") {
			t.Errorf("Expected blacklist error, but got: %v", err)
		}
	}
}

// RSA and EC algorithms verify; HS256 is rejected.
func TestDifferentSigningAlgorithms(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	testCases := []struct {
		name          string
		algorithm     string
		keyType       string
		shouldSucceed bool
	}{
		{"RS256 Algorithm", "RS256", "RSA", true},
		{"RS384 Algorithm", "RS384", "RSA", true},
		{"RS512 Algorithm", "RS512", "RSA", true},
		{"PS256 Algorithm", "PS256", "RSA", true},
		{"PS384 Algorithm", "PS384", "RSA", true},
		{"PS512 Algorithm", "PS512", "RSA", true},

		{"ES256 Algorithm", "ES256", "EC", true},
		{"ES384 Algorithm", "ES384", "EC", true},
		{"ES512 Algorithm", "ES512", "EC", true},

		// HS256 is unsupported.
		{"HS256 Algorithm", "HS256", "RSA", false},
		{"HS384 Algorithm", "HS384", "RSA", false},
		{"HS512 Algorithm", "HS512", "RSA", false},
		{"None Algorithm", "none", "RSA", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			standardClaims := map[string]interface{}{
				"iss":   "https://test-issuer.com",
				"aud":   "test-client-id",
				"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
				"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
				"sub":   "test-subject",
				"email": "user@example.com",
				"jti":   generateRandomString(16), // Generate unique JTI for each test
			}

			var jwtToken string
			var err error

			if tc.keyType == "RSA" {
				rsaJWK := JWK{
					Kty: "RSA",
					Kid: "test-key-id",
					Alg: tc.algorithm,
					N:   base64.RawURLEncoding.EncodeToString(ts.rsaPrivateKey.PublicKey.N.Bytes()),
					E:   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}), // 65537 in bytes
				}

				ts.mockJWKCache.JWKS = &JWKSet{
					Keys: []JWK{rsaJWK},
				}

				jwtToken, err = createTestJWT(ts.rsaPrivateKey, tc.algorithm, "test-key-id", standardClaims)
				if err != nil {
					if !tc.shouldSucceed {
						t.Logf("Expected failure creating JWT with %s algorithm: %v", tc.algorithm, err)
						return // expected for unsupported algorithms
					}
					t.Fatalf("Failed to create JWT with %s algorithm: %v", tc.algorithm, err)
				}
			} else if tc.keyType == "EC" {
				var curve elliptic.Curve
				switch tc.algorithm {
				case "ES256":
					curve = elliptic.P256()
				case "ES384":
					curve = elliptic.P384()
				case "ES512":
					curve = elliptic.P521()
				default:
					t.Fatalf("Unsupported EC algorithm: %s", tc.algorithm)
				}

				ecPrivateKey, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatalf("Failed to generate EC key for %s: %v", tc.algorithm, err)
				}

				ecJWK := createECJWK(ecPrivateKey, tc.algorithm, "test-ec-key-id")

				ts.mockJWKCache.JWKS = &JWKSet{
					Keys: []JWK{ecJWK},
				}

				if ts.tOidc.limiter == nil {
					ts.tOidc.limiter = rate.NewLimiter(rate.Every(time.Second), 10)
				}

				jwtToken, err = createTestJWTWithECKey(ecPrivateKey, tc.algorithm, "test-ec-key-id", standardClaims)
				if err != nil {
					t.Fatalf("Failed to create JWT with %s algorithm: %v", tc.algorithm, err)
				}
			} else {
				t.Fatalf("Unsupported key type: %s", tc.keyType)
			}

			err = ts.tOidc.VerifyToken(jwtToken)

			if tc.shouldSucceed {
				if err != nil {
					t.Errorf("Verification with %s failed: %v", tc.algorithm, err)
				} else {
					t.Logf("Successfully verified token with %s algorithm", tc.algorithm)
				}
			} else {
				if err == nil {
					t.Errorf("Verification with unsupported algorithm %s succeeded", tc.algorithm)
				} else {
					if !strings.Contains(err.Error(), "unsupported algorithm") {
						t.Errorf("Expected unsupported algorithm error for %s, but got: %v", tc.algorithm, err)
					} else {
						t.Logf("Correctly rejected unsupported algorithm %s: %v", tc.algorithm, err)
					}
				}
			}
		})
	}
}

// createTestJWTWithECKey signs a JWT with an EC key.
func createTestJWTWithECKey(privateKey *ecdsa.PrivateKey, alg, kid string, claims map[string]interface{}) (string, error) {
	header := map[string]interface{}{
		"alg": alg,
		"typ": "JWT",
		"kid": kid,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %v", err)
	}
	headerBase64 := base64.RawURLEncoding.EncodeToString(headerJSON)

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed to marshal claims: %v", err)
	}
	claimsBase64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signingInput := headerBase64 + "." + claimsBase64

	var signature []byte

	switch alg {
	case "ES256":
		h := crypto.SHA256.New()
		h.Write([]byte(signingInput))
		hashed := h.Sum(nil)
		r, s, err := ecdsa.Sign(rand.Reader, privateKey, hashed)
		if err != nil {
			return "", fmt.Errorf("failed to sign with ES256: %v", err)
		}
		// ES256: 32 bytes per coordinate.
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		if len(rBytes) < 32 {
			padded := make([]byte, 32)
			copy(padded[32-len(rBytes):], rBytes)
			rBytes = padded
		}
		if len(sBytes) < 32 {
			padded := make([]byte, 32)
			copy(padded[32-len(sBytes):], sBytes)
			sBytes = padded
		}
		signature = append(rBytes, sBytes...)
	case "ES384":
		h := crypto.SHA384.New()
		h.Write([]byte(signingInput))
		hashed := h.Sum(nil)
		r, s, err := ecdsa.Sign(rand.Reader, privateKey, hashed)
		if err != nil {
			return "", fmt.Errorf("failed to sign with ES384: %v", err)
		}
		// ES384: 48 bytes per coordinate.
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		if len(rBytes) < 48 {
			padded := make([]byte, 48)
			copy(padded[48-len(rBytes):], rBytes)
			rBytes = padded
		} else if len(rBytes) > 48 {
			rBytes = rBytes[len(rBytes)-48:]
		}
		if len(sBytes) < 48 {
			padded := make([]byte, 48)
			copy(padded[48-len(sBytes):], sBytes)
			sBytes = padded
		} else if len(sBytes) > 48 {
			sBytes = sBytes[len(sBytes)-48:]
		}
		signature = append(rBytes, sBytes...)
	case "ES512":
		h := crypto.SHA512.New()
		h.Write([]byte(signingInput))
		hashed := h.Sum(nil)
		r, s, err := ecdsa.Sign(rand.Reader, privateKey, hashed)
		if err != nil {
			return "", fmt.Errorf("failed to sign with ES512: %v", err)
		}
		// ES512: 66 bytes per coordinate (521 bits rounded up).
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		if len(rBytes) < 66 {
			padded := make([]byte, 66)
			copy(padded[66-len(rBytes):], rBytes)
			rBytes = padded
		} else if len(rBytes) > 66 {
			rBytes = rBytes[len(rBytes)-66:]
		}
		if len(sBytes) < 66 {
			padded := make([]byte, 66)
			copy(padded[66-len(sBytes):], sBytes)
			sBytes = padded
		} else if len(sBytes) > 66 {
			sBytes = sBytes[len(sBytes)-66:]
		}
		signature = append(rBytes, sBytes...)
	default:
		return "", fmt.Errorf("unsupported EC algorithm: %s", alg)
	}

	signatureBase64 := base64.RawURLEncoding.EncodeToString(signature)

	return signingInput + "." + signatureBase64, nil
}

// createECJWK builds a JWK from an EC private key.
func createECJWK(privateKey *ecdsa.PrivateKey, alg, kid string) JWK {
	var crv string
	switch privateKey.Curve {
	case elliptic.P256():
		crv = "P-256"
	case elliptic.P384():
		crv = "P-384"
	case elliptic.P521():
		crv = "P-521"
	default:
		panic("unsupported curve")
	}

	keySize := (privateKey.Curve.Params().BitSize + 7) / 8

	xBytes := privateKey.PublicKey.X.Bytes()
	yBytes := privateKey.PublicKey.Y.Bytes()

	if len(xBytes) < keySize {
		padded := make([]byte, keySize)
		copy(padded[keySize-len(xBytes):], xBytes)
		xBytes = padded
	}
	if len(yBytes) < keySize {
		padded := make([]byte, keySize)
		copy(padded[keySize-len(yBytes):], yBytes)
		yBytes = padded
	}

	return JWK{
		Kty: "EC",
		Kid: kid,
		Alg: alg,
		Crv: crv,
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

// Malformed tokens are rejected.
func TestMalformedTokens(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	testCases := []struct {
		name          string
		token         string
		expectedError string
	}{
		{
			name:          "Empty Token",
			token:         "",
			expectedError: "invalid JWT format",
		},
		{
			name:          "Missing Parts",
			token:         "header.payload",
			expectedError: "invalid JWT format",
		},
		{
			name:          "Invalid Base64 in Header",
			token:         "invalid!base64.payload.signature",
			expectedError: "failed to decode header",
		},
		{
			name:          "Invalid Base64 in Payload",
			token:         "eyJhbGciOiJSUzI1NiJ9.invalid!base64.signature",
			expectedError: "failed to decode claims",
		},
		{
			name:          "Invalid Base64 in Signature",
			token:         "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.invalid!base64",
			expectedError: "failed to decode signature",
		},
		{
			name:          "Invalid JSON in Header",
			token:         "eyJpbnZhbGlkIGpzb24=.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature",
			expectedError: "failed to decode header",
		},
		{
			name:          "Invalid JSON in Payload",
			token:         "eyJhbGciOiJSUzI1NiJ9.eyJpbnZhbGlkIGpzb24=.signature",
			expectedError: "failed to decode claims",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ts.tOidc.VerifyToken(tc.token)

			if err == nil {
				t.Errorf("Malformed token was incorrectly verified: %s", tc.token)
			} else {
				if !strings.Contains(err.Error(), tc.expectedError) {
					t.Errorf("Expected error containing '%s', but got: %v", tc.expectedError, err)
				}
			}
		})
	}
}

// Verification is rate limited.
func TestRateLimiting(t *testing.T) {
	tc := newTestCleanup(t)

	logger := NewLogger("debug")

	ts := NewTestSuite(t)
	ts.Setup()

	tokenBlacklist := tc.addCache(NewCache())
	tokenCache := tc.addTokenCache(NewTokenCache())
	tOidc := &TraefikOidc{
		issuerURL:      "https://test-issuer.com",
		clientID:       "test-client-id",
		audience:       "test-client-id",
		clientSecret:   "test-client-secret",
		jwkCache:       ts.mockJWKCache,
		jwksURL:        "https://test-jwks-url.com",
		tokenBlacklist: tokenBlacklist,
		tokenCache:     tokenCache,
		// 2 requests per 10 seconds
		limiter:            rate.NewLimiter(rate.Every(10*time.Second), 2),
		logger:             logger,
		allowedUserDomains: map[string]struct{}{"example.com": {}},
		excludedURLs:       map[string]struct{}{"/favicon": {}},
		httpClient:         &http.Client{},
		extractClaimsFunc:  extractClaims,
	}

	tOidc.jwtVerifier = tOidc
	tOidc.tokenVerifier = tOidc

	validJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create valid JWT: %v", err)
	}

	err = tOidc.VerifyToken(validJWT)
	if err != nil {
		t.Fatalf("First token verification failed unexpectedly: %v", err)
	}

	validJWT2, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create second valid JWT: %v", err)
	}

	err = tOidc.VerifyToken(validJWT2)
	if err != nil {
		t.Fatalf("Second token verification failed unexpectedly: %v", err)
	}

	validJWT3, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create third valid JWT: %v", err)
	}

	err = tOidc.VerifyToken(validJWT3)
	if err == nil {
		t.Errorf("Third token verification succeeded despite rate limiting")
	} else {
		if !strings.Contains(strings.ToLower(err.Error()), "rate") {
			t.Errorf("Expected rate limiting error, but got: %v", err)
		}
	}
}

// A forged Authorization header without a session does not authenticate.
func TestAuthorizationHeaderBypass(t *testing.T) {
	tc := newTestCleanup(t)

	ts := NewTestSuite(t)
	ts.Setup()

	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Authenticated"))
	})

	tokenBlacklist := tc.addCache(NewCache())
	tokenCache := tc.addTokenCache(NewTokenCache())
	tOidc := &TraefikOidc{
		next:               nextHandler,
		name:               "test",
		redirURLPath:       "/callback",
		logoutURLPath:      "/callback/logout",
		issuerURL:          "https://test-issuer.com",
		clientID:           "test-client-id",
		audience:           "test-client-id",
		clientSecret:       "test-client-secret",
		jwkCache:           ts.mockJWKCache,
		jwksURL:            "https://test-jwks-url.com",
		tokenBlacklist:     tokenBlacklist,
		tokenCache:         tokenCache,
		limiter:            rate.NewLimiter(rate.Every(time.Second), 10),
		logger:             NewLogger("debug"),
		allowedUserDomains: map[string]struct{}{"example.com": {}},
		excludedURLs:       map[string]struct{}{"/favicon": {}},
		httpClient:         &http.Client{},
		initComplete:       make(chan struct{}),
		sessionManager:     ts.sessionManager,
	}
	close(tOidc.initComplete)

	req := httptest.NewRequest("GET", "/protected", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "example.com")

	req.Header.Set("Authorization", "Bearer "+ts.token)

	resp := httptest.NewRecorder()

	tOidc.ServeHTTP(resp, req)

	// The request is redirected or refused.
	if resp.Code == http.StatusOK {
		body := resp.Body.String()
		if body == "Authenticated" {
			t.Errorf("Authorization header bypass succeeded - request was authenticated without a valid session")
		}
	}

	// 302 or 401
	expectedCodes := []int{http.StatusFound, http.StatusUnauthorized}
	codeFound := false
	for _, code := range expectedCodes {
		if resp.Code == code {
			codeFound = true
			break
		}
	}

	if !codeFound {
		t.Errorf("Expected status code to be one of %v, but got %d", expectedCodes, resp.Code)
	}
}

// An empty aud is rejected.
func TestEmptyAudience(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	emptyAudJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "", // Empty audience
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create JWT with empty audience: %v", err)
	}

	err = ts.tOidc.VerifyToken(emptyAudJWT)

	if err == nil {
		t.Errorf("Token with empty audience was incorrectly verified")
	} else {
		if !strings.Contains(err.Error(), "invalid audience") {
			t.Errorf("Expected invalid audience error, but got: %v", err)
		}
	}
}

// An empty iss is rejected.
func TestEmptyIssuer(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	emptyIssJWT, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "", // Empty issuer
		"aud":   "test-client-id",
		"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
		"iat":   float64(time.Now().Add(-2 * time.Minute).Unix()),
		"sub":   "test-subject",
		"email": "user@example.com",
		"jti":   generateRandomString(16),
	})
	if err != nil {
		t.Fatalf("Failed to create JWT with empty issuer: %v", err)
	}

	err = ts.tOidc.VerifyToken(emptyIssJWT)

	if err == nil {
		t.Errorf("Token with empty issuer was incorrectly verified")
	} else {
		if !strings.Contains(err.Error(), "invalid issuer") {
			t.Errorf("Expected invalid issuer error, but got: %v", err)
		}
	}
}

// A callback must not redirect to an attacker's domain.
func TestInvalidRedirectURI(t *testing.T) {
	tc := newTestCleanup(t)

	ts := NewTestSuite(t)
	ts.Setup()

	req := httptest.NewRequest("GET", "/callback?state=validstate&code=validcode&redirect_uri=https://evil.com", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "example.com")

	session, err := ts.sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}

	session.mainSession.Values["state"] = "validstate"
	session.mainSession.Values["redirect"] = "/legitimate-redirect"

	resp := httptest.NewRecorder()
	if err := session.Save(req, resp); err != nil {
		t.Fatalf("Failed to save session: %v", err)
	}

	cookies := resp.Result().Cookies()

	req = httptest.NewRequest("GET", "/callback?state=validstate&code=validcode&redirect_uri=https://evil.com", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "example.com")

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenBlacklist := tc.addCache(NewCache())
	tokenCache := tc.addTokenCache(NewTokenCache())
	tOidc := &TraefikOidc{
		next:               nextHandler,
		name:               "test",
		redirURLPath:       "/callback",
		logoutURLPath:      "/callback/logout",
		issuerURL:          "https://test-issuer.com",
		clientID:           "test-client-id",
		audience:           "test-client-id",
		clientSecret:       "test-client-secret",
		jwkCache:           ts.mockJWKCache,
		jwksURL:            "https://test-jwks-url.com",
		tokenBlacklist:     tokenBlacklist,
		tokenCache:         tokenCache,
		limiter:            rate.NewLimiter(rate.Every(time.Second), 10),
		logger:             NewLogger("debug"),
		allowedUserDomains: map[string]struct{}{"example.com": {}},
		excludedURLs:       map[string]struct{}{"/favicon": {}},
		httpClient:         &http.Client{},
		initComplete:       make(chan struct{}),
		sessionManager:     ts.sessionManager,
		tokenExchanger:     ts.tOidc.tokenExchanger,
	}
	close(tOidc.initComplete)

	resp = httptest.NewRecorder()
	tOidc.ServeHTTP(resp, req)

	// The Location must not point at evil.com.
	location := resp.Header().Get("Location")
	if location != "" && strings.Contains(location, "evil.com") {
		t.Errorf("Open redirect vulnerability - redirected to %s", location)
	}

	// The legitimate URL.
	if location != "" && !strings.Contains(location, "/legitimate-redirect") {
		t.Errorf("Expected redirect to /legitimate-redirect, but got: %s", location)
	}
}

// RSA keys under 2048 bits (NIST minimum) are rejected.
func TestJWTRSAKeySizeMinimum(t *testing.T) {
	tc := newTestCleanup(t)
	logger := NewLogger("debug")

	mkToidc := func(pub *rsa.PublicKey) *TraefikOidc {
		jwk := JWK{
			Kty: "RSA",
			Kid: "test-key-id",
			Alg: "RS256",
			N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}), // 65537
		}
		o := &TraefikOidc{
			issuerURL:         "https://test-issuer.com",
			clientID:          "test-client-id",
			audience:          "test-client-id",
			clientSecret:      "test-client-secret",
			jwkCache:          &MockJWKCache{JWKS: &JWKSet{Keys: []JWK{jwk}}, Err: nil},
			jwksURL:           "https://test-jwks-url.com",
			tokenBlacklist:    tc.addCache(NewCache()),
			tokenCache:        tc.addTokenCache(NewTokenCache()),
			limiter:           rate.NewLimiter(rate.Every(time.Second), 10),
			logger:            logger,
			excludedURLs:      map[string]struct{}{},
			httpClient:        &http.Client{},
			extractClaimsFunc: extractClaims,
		}
		o.jwtVerifier = o
		o.tokenVerifier = o
		return o
	}

	claims := func() map[string]interface{} {
		return map[string]interface{}{
			"iss": "https://test-issuer.com",
			"aud": "test-client-id",
			"exp": float64(time.Now().Add(1 * time.Hour).Unix()),
			"iat": float64(time.Now().Add(-2 * time.Minute).Unix()),
			"sub": "test-subject",
			"jti": "rsa-keysize-" + generateRandomString(8),
		}
	}

	t.Run("weak 1024-bit RSA key rejected", func(t *testing.T) {
		weak, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatalf("failed to generate weak key: %v", err)
		}
		o := mkToidc(&weak.PublicKey)
		tok, err := createTestJWT(weak, "RS256", "test-key-id", claims())
		if err != nil {
			t.Fatalf("failed to create JWT: %v", err)
		}
		err = o.VerifyToken(tok)
		if err == nil {
			t.Fatal("expected 1024-bit RSA token to be rejected, but verification succeeded")
		}
	})

	t.Run("2048-bit RSA key accepted", func(t *testing.T) {
		strong, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate strong key: %v", err)
		}
		o := mkToidc(&strong.PublicKey)
		tok, err := createTestJWT(strong, "RS256", "test-key-id", claims())
		if err != nil {
			t.Fatalf("failed to create JWT: %v", err)
		}
		if err = o.VerifyToken(tok); err != nil {
			t.Fatalf("expected 2048-bit RSA token to verify, got: %v", err)
		}
	})
}
