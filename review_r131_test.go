package traefikoidc

import (
	"net/http/httptest"
	"testing"
	"time"
)

// An expired access token requests a refresh even when the ID token is still valid.
func TestStandardExpiredAccessTokenWithValidIDToken_RequestsRefresh(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	now := time.Now()

	accessToken, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(now.Add(-time.Hour).Unix()), // EXPIRED
		"iat":   float64(now.Add(-2 * time.Hour).Unix()),
		"nbf":   float64(now.Add(-2 * time.Hour).Unix()),
		"sub":   "test-user",
		"scope": "openid profile email",
		"jti":   "r131-expired-access",
	})
	if err != nil {
		t.Fatalf("create access token: %v", err)
	}

	idToken, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(now.Add(time.Hour).Unix()), // still valid
		"iat":   float64(now.Add(-2 * time.Minute).Unix()),
		"nbf":   float64(now.Add(-2 * time.Minute).Unix()),
		"sub":   "test-user",
		"nonce": "test-nonce",
	})
	if err != nil {
		t.Fatalf("create id token: %v", err)
	}

	session, err := ts.tOidc.sessionManager.GetSession(httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	session.SetAuthenticated(true)
	session.SetAccessToken(accessToken)
	session.SetIDToken(idToken)
	session.SetRefreshToken("refresh-token-123")

	rs := (&requestState{}).captureSession(session)
	authenticated, needsRefresh, reauth := ts.tOidc.validateStandardTokensRS(rs)

	if !authenticated {
		t.Fatalf("session is still authenticated via the valid ID token (auth=%v refresh=%v reauth=%v)", authenticated, needsRefresh, reauth)
	}
	if !needsRefresh {
		t.Fatalf("expired access token with valid ID token must request refresh, got auth=%v refresh=%v reauth=%v", authenticated, needsRefresh, reauth)
	}
}

// Control: a valid access token causes no refresh.
func TestStandardValidAccessTokenWithValidIDToken_NoRefresh(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	now := time.Now()

	accessToken, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(now.Add(time.Hour).Unix()), // still valid
		"iat":   float64(now.Add(-2 * time.Minute).Unix()),
		"nbf":   float64(now.Add(-2 * time.Minute).Unix()),
		"sub":   "test-user",
		"scope": "openid profile email",
		"jti":   "r131-valid-access",
	})
	if err != nil {
		t.Fatalf("create access token: %v", err)
	}

	idToken, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss":   "https://test-issuer.com",
		"aud":   "test-client-id",
		"exp":   float64(now.Add(time.Hour).Unix()),
		"iat":   float64(now.Add(-2 * time.Minute).Unix()),
		"nbf":   float64(now.Add(-2 * time.Minute).Unix()),
		"sub":   "test-user",
		"nonce": "test-nonce",
	})
	if err != nil {
		t.Fatalf("create id token: %v", err)
	}

	session, err := ts.tOidc.sessionManager.GetSession(httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	session.SetAuthenticated(true)
	session.SetAccessToken(accessToken)
	session.SetIDToken(idToken)
	session.SetRefreshToken("refresh-token-123")

	rs := (&requestState{}).captureSession(session)
	authenticated, needsRefresh, _ := ts.tOidc.validateStandardTokensRS(rs)

	if !authenticated {
		t.Fatalf("valid session must authenticate")
	}
	if needsRefresh {
		t.Fatalf("still-valid access token must not request refresh")
	}
}
