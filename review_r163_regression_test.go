package traefikoidc

import (
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"testing"
	"time"
)

// With strictAudienceValidation, an access token whose aud is only clientID is rejected, although
// it classifies as an ID token.
func TestR163_StrictAudienceRejectsClientIdOnlyAccessToken(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.strictAudienceValidation = true
	ts.tOidc.audience = "https://my-api.example.com" // differs from clientID

	tok, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss": "https://test-issuer.com",
		"aud": "test-client-id", // clientID only
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"iat": float64(time.Now().Unix()),
		"sub": "test-user",
		"jti": "r163-aud-jti",
	})
	if err != nil {
		t.Fatalf("createTestJWT: %v", err)
	}

	req := httptest.NewRequest("GET", "https://example.com/test", nil)
	session, err := ts.tOidc.sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	session.SetAuthenticated(true)
	session.SetAccessToken(tok)

	rs := (&requestState{}).captureSession(session)
	authenticated, _, _ := ts.tOidc.validateStandardTokensRS(rs)
	if authenticated {
		t.Error("strict mode must reject an access token whose aud is only the client id, not the configured audience")
	}
}

// When combined storage overflows into the per-token format, the old combined chunks are expired,
// or they shadow the new tokens on the next load.
func TestR163_ChunkOverflowExpiresStaleCombined(t *testing.T) {
	sm := createTestSessionManager(t)
	chunkName := sm.combinedChunkCookieName(0)

	reqA := httptest.NewRequest("GET", "/", nil)
	sA, err := sm.GetSession(reqA)
	if err != nil {
		t.Fatalf("create small session: %v", err)
	}
	sA.useCombinedStorage = true
	sA.SetRefreshToken("small-token")
	recA := httptest.NewRecorder()
	if err := sA.Save(reqA, recA); err != nil {
		t.Fatalf("save small combined session: %v", err)
	}

	// A token that overflows the combined envelope.
	big := make([]byte, 17*1024)
	if _, err := rand.Read(big); err != nil {
		t.Fatalf("rand: %v", err)
	}
	bigToken := base64.RawURLEncoding.EncodeToString(big)

	reqB := httptest.NewRequest("GET", "/", nil)
	for _, c := range recA.Result().Cookies() {
		reqB.AddCookie(c)
	}
	sB, err := sm.GetSession(reqB)
	if err != nil {
		t.Fatalf("load session for overflow: %v", err)
	}
	sB.useCombinedStorage = true
	sB.SetRefreshToken(bigToken)
	recB := httptest.NewRecorder()
	if err := sB.Save(reqB, recB); err != nil {
		t.Fatalf("overflow Save must fall back to legacy, got: %v", err)
	}

	// The old combined chunk must be expired.
	chunkExpired := false
	for _, c := range recB.Result().Cookies() {
		if c.Name == chunkName && c.MaxAge <= 0 {
			chunkExpired = true
			break
		}
	}
	if !chunkExpired {
		t.Fatalf("overflow fallback must expire the stale combined chunk cookie %q; without it GetSession keeps serving the old combined payload", chunkName)
	}
}
