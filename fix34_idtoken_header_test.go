package traefikoidc

// An oversized ID token must be dropped from X-Auth-Request-Token, not truncated: a consumer that
// only decodes a truncated JWT reads silently wrong claims.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An ID token over headerTemplateMaxLen is not forwarded at all.
func TestForwardAuthorized_OversizedIDTokenDropsHeaderInsteadOfTruncating(t *testing.T) {
	oidc := &TraefikOidc{
		next:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger: NewLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	oversizedIDToken := strings.Repeat("a", headerTemplateMaxLen+1)
	p := &principal{
		Identifier: "user",
		IDToken:    oversizedIDToken,
	}
	oidc.forwardAuthorized(rw, req, p)

	if got := req.Header.Get("X-Auth-Request-Token"); got != "" {
		t.Fatalf("X-Auth-Request-Token must be dropped (not truncated) for an oversized ID token; got %d bytes, want header absent", len(got))
	}
}

// Control: an ID token within the limit is forwarded unchanged.
func TestForwardAuthorized_IDTokenWithinLimitStillForwarded(t *testing.T) {
	oidc := &TraefikOidc{
		next:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger: NewLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	idToken := "header.payload.signature"
	p := &principal{
		Identifier: "user",
		IDToken:    idToken,
	}
	oidc.forwardAuthorized(rw, req, p)

	if got := req.Header.Get("X-Auth-Request-Token"); got != idToken {
		t.Fatalf("X-Auth-Request-Token = %q, want the unmodified ID token %q", got, idToken)
	}
}
