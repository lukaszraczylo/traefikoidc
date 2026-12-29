package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"text/template"
)

// The bearer Authorization strip runs before header templates, so an operator's Authorization
// template survives.
func TestForwardAuthorized_BearerStripPreservesTemplatedAuthorization(t *testing.T) {
	var forwarded *http.Request
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = r.Clone(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	authTpl := template.Must(template.New("auth").Parse("Bearer {{.AccessToken}}"))
	oidc := &TraefikOidc{
		logger:                   NewLogger("debug"),
		next:                     next,
		stripAuthorizationHeader: true,
		headerTemplates: map[string]*template.Template{
			"Authorization": authTpl,
		},
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("Authorization", "Bearer raw-inbound-token")

	rec := httptest.NewRecorder()
	oidc.forwardAuthorized(rec, req, &principal{
		Source:      sourceBearer,
		AccessToken: "access-token-x",
	})

	d := forwarded.Header.Get("Authorization")
	// The templated value replaces the raw inbound token.
	if d != "Bearer access-token-x" {
		t.Fatalf("Authorization = %q, want %q", d, "Bearer access-token-x")
	}
}

// Default: the raw inbound bearer header is removed.
func TestForwardAuthorized_BearerStripDefault(t *testing.T) {
	var forwarded *http.Request
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = r.Clone(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	oidc := &TraefikOidc{
		logger:                   NewLogger("debug"),
		next:                     next,
		stripAuthorizationHeader: true,
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("Authorization", "Bearer raw-inbound-token")

	rec := httptest.NewRecorder()
	oidc.forwardAuthorized(rec, req, &principal{Source: sourceBearer})

	if v := forwarded.Header.Get("Authorization"); v != "" {
		t.Fatalf("Authorization = %q, want empty (stripped)", v)
	}
}
