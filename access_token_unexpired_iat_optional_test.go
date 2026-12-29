package traefikoidc

import (
	"testing"
	"time"
)

// A lenient-audience access token without iat must pass accessTokenUnexpired, because jwt.Verify
// treats iat as optional. Without this, such a session with no ID token is forced to refresh or
// re-authenticate.
func TestAccessTokenUnexpired_IatOptional(t *testing.T) {
	tm := &TraefikOidc{}
	now := time.Now()

	noIat := makeTestJWT(t, map[string]interface{}{
		"exp": float64(now.Add(time.Hour).Unix()),
	})
	if !tm.accessTokenUnexpired(noIat) {
		t.Error("a token with a valid exp and no iat must be accepted, matching jwt.Verify's iat-optional contract (R126/FIX-27)")
	}
}

// iat is optional, not ignored: a present iat in the future is still rejected.
func TestAccessTokenUnexpired_IatStillBoundedWhenPresent(t *testing.T) {
	tm := &TraefikOidc{}
	now := time.Now()

	futureIat := makeTestJWT(t, map[string]interface{}{
		"exp": float64(now.Add(time.Hour).Unix()),
		"iat": float64(now.Add(time.Hour).Unix()),
	})
	if tm.accessTokenUnexpired(futureIat) {
		t.Error("a present iat far in the future (used-before-issued) must still be rejected")
	}
}
