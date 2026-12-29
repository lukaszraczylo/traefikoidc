package traefikoidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// r147AzureUnverifiableToken carries the Microsoft nonce header and a far-future exp, so only the
// blacklist can reject it.
func r147AzureUnverifiableToken(exp time.Time) string {
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kty": "RSA", "nonce": "proprietary-nonce"})
	payload, _ := json.Marshal(map[string]any{
		"sub": "user-123",
		"exp": float64(exp.Unix()),
		"aud": "graph.windows.net",
	})
	part := func(b []byte) string {
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return part(header) + "." + part(payload) + "." + part([]byte("sig"))
}

// The unverifiable Azure token branch checks the blacklist.
func TestAzureUnverifiable_BlacklistedRejected(t *testing.T) {
	oidc := &TraefikOidc{
		logger:         newNoOpLogger(),
		issuerURL:      "https://login.microsoftonline.com/common",
		tokenBlacklist: newMapCache(),
	}

	tok := r147AzureUnverifiableToken(time.Now().Add(time.Hour))
	rs := &requestState{
		authenticated: true,
		accessToken:   tok,
		// no ID token: unverifiable branch
	}

	// The exact raw token.
	oidc.tokenBlacklist.Set(tok, time.Now().Unix(), time.Minute)

	authenticated, _, _ := oidc.validateAzureTokensRS(rs)
	if authenticated {
		t.Fatal("revoked Azure unverifiable token must not authenticate (R147 blacklist gate)")
	}
}

// An unrevoked token authenticates.
func TestAzureUnverifiable_NotBlacklistedPasses(t *testing.T) {
	oidc := &TraefikOidc{
		logger:         newNoOpLogger(),
		issuerURL:      "https://login.microsoftonline.com/common",
		tokenBlacklist: newMapCache(),
	}

	rs := &requestState{
		authenticated: true,
		accessToken:   r147AzureUnverifiableToken(time.Now().Add(time.Hour)),
	}

	authenticated, _, _ := oidc.validateAzureTokensRS(rs)
	if !authenticated {
		t.Fatal("unrevoked, unexpired unverifiable Azure token should authenticate")
	}
}

// The redirect to the IdP carries Cache-Control: no-store.
func TestInitializeAuthentication_RedirectNoStore(t *testing.T) {
	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false, "", "", 0,
		newNoOpLogger(),
	)
	if err != nil {
		t.Fatalf("session manager: %v", err)
	}
	defer sessionManager.Shutdown()

	oidc := &TraefikOidc{
		sessionManager: sessionManager,
		logger:         newNoOpLogger(),
		issuerURL:      "https://provider.example.com",
		authURL:        "https://provider.example.com/authorize",
		clientID:       "client-123",
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	sess, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	defer sess.returnToPoolSafely()

	rw := httptest.NewRecorder()
	oidc.defaultInitiateAuthentication(rw, req, sess, "https://provider.example.com/callback")

	if rw.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect to IdP, got %d", rw.Code)
	}
	if got := rw.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("auth redirect must be no-store, got Cache-Control=%q", got)
	}
}
