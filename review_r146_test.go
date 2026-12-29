package traefikoidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// The bearer path honors IdP-initiated logout markers, like the cookie path.
func TestBearer_LogoutInvalidatedSubjectRejected(t *testing.T) {
	nextCalled := false
	oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	now := time.Now()
	token := r146BearerToken(now.Add(-time.Minute)) // issued before the logout
	seedVerified(t, oidc, token, map[string]interface{}{"sub": "user-123"})

	inv := newMapCache()
	oidc.sessionInvalidationCache = inv
	inv.Set(oidc.buildSessionInvalidationKey("sub", "user-123"), now.Unix(), time.Minute)

	if _, bErr := oidc.buildPrincipalFromBearerToken(token); bErr == nil {
		t.Fatal("bearer for a logged-out subject must be rejected (session invalidation honored)")
	}
	if nextCalled {
		t.Fatal("rejected bearer must not be forwarded downstream")
	}
}

// r146BearerToken builds a parseable JWT with the given iat.
func r146BearerToken(iat time.Time) string {
	payload, _ := json.Marshal(map[string]any{
		"sub": "user-123",
		"exp": float64(iat.Add(time.Hour).Unix()),
		"iat": float64(iat.Unix()),
	})
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

// A token issued after the logout passes.
func TestBearer_FreshlyIssuedTokenAfterLogoutPasses(t *testing.T) {
	oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	now := time.Now()
	token := r146BearerToken(now) // issued after the logout
	seedVerified(t, oidc, token, map[string]interface{}{"sub": "user-123"})

	inv := newMapCache()
	oidc.sessionInvalidationCache = inv
	inv.Set(oidc.buildSessionInvalidationKey("sub", "user-123"), now.Add(-time.Minute).Unix(), time.Minute)

	if _, bErr := oidc.buildPrincipalFromBearerToken(token); bErr != nil {
		t.Fatalf("a bearer issued after the logout must pass, got: %v", bErr)
	}
}

// An https provider must not yield http endpoints.
func TestValidateDiscoveredEndpoint_SchemeDowngradeRejected(t *testing.T) {
	oidc := &TraefikOidc{
		providerURL: "https://provider.example.com",
		logger:      newNoOpLogger(),
	}

	if err := oidc.validateDiscoveredEndpoint("http://provider.example.com/token", false); err == nil {
		t.Fatal("an http endpoint for an https provider must be rejected (scheme downgrade)")
	}
	if err := oidc.validateDiscoveredEndpoint("https://provider.example.com/token", false); err != nil {
		t.Fatalf("an https endpoint for an https provider must pass, got: %v", err)
	}

	// An http provider may use http endpoints.
	local := &TraefikOidc{
		providerURL: "http://localhost:8080",
		logger:      newNoOpLogger(),
	}
	if err := local.validateDiscoveredEndpoint("http://localhost:8080/jwks", true); err != nil {
		t.Fatalf("an http provider with an http endpoint must pass, got: %v", err)
	}
}
