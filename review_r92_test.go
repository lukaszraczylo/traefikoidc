package traefikoidc

import (
	"testing"
	"time"
)

// The lenient audience path also rejects a future nbf.
func TestR92LenientPathRejectsFutureNbf(t *testing.T) {
	tm := &TraefikOidc{}
	now := time.Now()

	notYetValid := makeTestJWT(t, map[string]interface{}{
		"exp": float64(now.Add(time.Hour).Unix()),
		"iat": float64(now.Add(-time.Minute).Unix()),
		"nbf": float64(now.Add(10 * time.Minute).Unix()), // not yet valid
	})
	if tm.accessTokenUnexpired(notYetValid) {
		t.Error("access token with future nbf was accepted on the lenient-audience path (not-yet-valid token trusted)")
	}

	// No nbf and valid exp is accepted.
	valid := makeTestJWT(t, map[string]interface{}{
		"exp": float64(now.Add(time.Hour).Unix()),
		"iat": float64(now.Add(-time.Minute).Unix()),
	})
	if !tm.accessTokenUnexpired(valid) {
		t.Error("token with valid exp and no nbf should be accepted")
	}
}
