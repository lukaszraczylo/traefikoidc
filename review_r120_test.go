package traefikoidc

import (
	"testing"
	"time"
)

// RevokeToken must evict the cached introspection result: an opaque token has no jti, so a cached
// "active" verdict would keep it alive.
func TestRevokeToken_EvictsIntrospectionCache(t *testing.T) {
	introCache := NewCache()
	introCache.Set("opaque-token", &IntrospectionResponse{Active: true}, time.Minute)

	oidc := &TraefikOidc{
		logger:             NewLogger("error"),
		introspectionCache: introCache,
		tokenCache:         NewTokenCache(),
		tokenBlacklist:     NewCache(),
	}

	oidc.RevokeToken("opaque-token")

	if _, found := introCache.Get("opaque-token"); found {
		t.Fatal("revoked opaque token must not be served a cached active introspection result")
	}
}

// The grace-window skip uses the access token's expiry, since that token is forwarded; the ID
// token only for opaque access tokens.
func TestShouldSkipGraceRefresh_UsesAccessTokenExpiry(t *testing.T) {
	now := time.Now()
	const grace = 60 * time.Second

	accessWithinGrace := makeJWTForTest(map[string]any{"exp": float64(now.Add(30 * time.Second).Unix())})
	accessFresh := makeJWTForTest(map[string]any{"exp": float64(now.Add(time.Hour).Unix())})
	idFresh := makeJWTForTest(map[string]any{"exp": float64(now.Add(time.Hour).Unix())})

	// Access token within grace: no skip.
	if skipRefreshForTokens(accessWithinGrace, idFresh, grace) {
		t.Fatal("access token inside the grace window must trigger refresh even when the ID token is fresh")
	}

	// Far outside grace: skip.
	if !skipRefreshForTokens(accessFresh, idFresh, grace) {
		t.Fatal("access token outside the grace window should skip the refresh")
	}

	// Opaque access token falls back to the ID token.
	if !skipRefreshForTokens("opaque-access-token", idFresh, grace) {
		t.Fatal("opaque access token should fall back to the fresh ID token and skip")
	}
}
