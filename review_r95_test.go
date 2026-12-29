package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Forged identity headers are deleted even when the middleware sets no value.
func TestForwardAuthorizedClearsForgedIdentityHeaders(t *testing.T) {
	oidc := &TraefikOidc{
		next:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger:         NewLogger("error"),
		groupClaimName: "groups",
		roleClaimName:  "roles",
		minimalHeaders: true,
	}

	// A user without groups or roles.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-User-Groups", "admin")
	req.Header.Set("X-User-Roles", "superuser")
	req.Header.Set("X-Forwarded-User", "forged@attacker.example")
	req.Header.Set("X-Auth-Request-User", "forged")
	rw := httptest.NewRecorder()
	p := &principal{Identifier: "realuser", Claims: map[string]interface{}{"sub": "subject"}}
	oidc.forwardAuthorized(rw, req, p)

	// No client value survives.
	if got := req.Header.Get("X-User-Groups"); got != "" {
		t.Fatalf("forged X-User-Groups survived to backend: %q", got)
	}
	if got := req.Header.Get("X-User-Roles"); got != "" {
		t.Fatalf("forged X-User-Roles survived to backend: %q", got)
	}
	if got := req.Header.Get("X-Auth-Request-User"); got != "" {
		t.Fatalf("forged X-Auth-Request-User survived to backend: %q", got)
	}
	// X-Forwarded-User is overwritten with the principal.
	if got := req.Header.Get("X-Forwarded-User"); got != "realuser" {
		t.Fatalf("expected X-Forwarded-User to be the authoritative identifier %q, got %q", "realuser", got)
	}
}
