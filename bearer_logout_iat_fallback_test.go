package traefikoidc

import (
	"testing"
	"time"
)

// A bearer token without iat must not escape backchannel logout: the createdAt fallback is zero
// time, never time.Now(), which would look newer than any logout.
func TestBearerLogoutInvalidation_NoIatFallsClosedNotOpen(t *testing.T) {
	cache := NewCache()
	defer cache.Close()

	oidc := makeBearerOIDC(t, nil)
	oidc.sessionInvalidationCache = cache
	// maxTokenAge = 0 isolates the logout check: with it set (New() defaults it to 24h),
	// enforceIatAge rejects an iat-less token first.
	oidc.maxTokenAge = 0

	claims := defaultBearerClaims()
	delete(claims, "iat") // iat is optional
	claims["sub"] = "user-1"
	claims["sid"] = "session-1"

	token := makeBearerJWT(t, defaultBearerHeader(), claims)
	seedVerified(t, oidc, token, claims)

	// Written directly, an hour back, so the comparison does not depend on two clock reads.
	invalidatedAt := time.Now().Add(-time.Hour).Unix()
	cache.Set(oidc.buildSessionInvalidationKey("sid", "session-1"), invalidatedAt, time.Hour)

	_, bErr := oidc.buildPrincipalFromBearerToken(token)
	if bErr == nil {
		t.Fatal("a bearer token without iat, whose sid was invalidated by backchannel logout, must be rejected (fail closed), not authenticated as if issued after the logout")
	}
}

// A token issued before the logout is rejected, one issued after passes.
func TestBearerLogoutInvalidation_WithIatStillHonored(t *testing.T) {
	cache := NewCache()
	defer cache.Close()

	oidc := makeBearerOIDC(t, nil)
	oidc.sessionInvalidationCache = cache

	if err := oidc.invalidateSession("session-2", ""); err != nil {
		t.Fatalf("invalidateSession: %v", err)
	}

	staleClaims := defaultBearerClaims()
	staleClaims["sub"] = "user-2"
	staleClaims["sid"] = "session-2"
	staleClaims["iat"] = float64(time.Now().Add(-time.Hour).Unix())
	staleToken := makeBearerJWT(t, defaultBearerHeader(), staleClaims)
	seedVerified(t, oidc, staleToken, staleClaims)

	if _, bErr := oidc.buildPrincipalFromBearerToken(staleToken); bErr == nil {
		t.Fatal("a token issued before the logout must still be invalidated")
	}

	freshClaims := defaultBearerClaims()
	freshClaims["sub"] = "user-3"
	freshClaims["sid"] = "session-3"
	freshClaims["iat"] = float64(time.Now().Unix())
	freshToken := makeBearerJWT(t, defaultBearerHeader(), freshClaims)
	seedVerified(t, oidc, freshToken, freshClaims)

	if _, bErr := oidc.buildPrincipalFromBearerToken(freshToken); bErr != nil {
		t.Fatalf("a freshly issued token for an uninvalidated sid must pass, got: %v", bErr)
	}
}
