package traefikoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func newExcludedPathPlugin(t *testing.T, next http.Handler) *TraefikOidc {
	t.Helper()
	cfg := CreateConfig()
	cfg.ProviderURL = "https://127.0.0.1:1/realm"
	cfg.ClientID, cfg.ClientSecret, cfg.CallbackURL = "client", "secret", "/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.ExcludedURLs = []string{"/public"}
	cfg.AllowUnauthenticatedPreflight = true
	cfg.Headers = []TemplatedHeader{{Name: "X-User-Email", Value: "{{.Claims.email}}"}}
	h, err := New(context.Background(), next, cfg, "excluded-path-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plugin, ok := h.(*TraefikOidc)
	if !ok {
		t.Fatalf("New returned %T", h)
	}
	t.Cleanup(func() { _ = plugin.Close() })
	return plugin
}

// A path that an upstream can resolve differently from the plugin must not skip authentication
// (GHSA-cmqq-2cp6-g7x9).
func TestAmbiguousPathIsNotExcluded(t *testing.T) {
	plugin := newExcludedPathPlugin(t, http.NotFoundHandler())

	for target, want := range map[string]bool{
		"/favicon":                     true,
		"/favicon.ico":                 true,
		"/public/page":                 true,
		"/public//page":                true,
		"/public/page;v=1":             true,
		"/public/a%20b.json":           true,
		"/public/..page":               true,
		"/admin":                       false,
		"/favicon/../admin":            false,
		"/favicon/..;/admin":           false,
		"/favicon/..%3b/admin":         false,
		"/favicon/..%3Bx=1/a":          false,
		"/favicon/.;/admin":            false,
		"/favicon/%3b/../admin":        false,
		"/favicon/;x/admin":            false,
		"/favicon/%2e%2e/admin":        false,
		"/public/..;/admin":            false,
		"/public/./page":               false,
		"/favicon/..%5cadmin":          false,
		"/favicon/%252e%252e/a":        false,
		"/favicon/..%2fadmin":          false,
		"/admin/x%2f..%2ffavicon":      false,
		"/admin/x%2F..%2F..%2Ffavicon": false,
		"/admin/x/../../favicon":       false,
	} {
		req := httptest.NewRequest(http.MethodGet, "http://app.test"+target, nil)
		got, reason := plugin.shouldBypassAuth(req)
		if got != want {
			t.Errorf("%s: bypass=%v (%s), want %v", target, got, reason, want)
		}
	}
}

// A client must not set a configured header on a request that skips
// authentication.
func TestUnauthenticatedBypassStripsConfiguredHeaders(t *testing.T) {
	var upstream http.Header
	plugin := newExcludedPathPlugin(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		upstream = r.Header.Clone()
	}))

	excluded := httptest.NewRequest(http.MethodGet, "http://app.test/public/page", nil)
	preflight := httptest.NewRequest(http.MethodOptions, "http://app.test/admin", nil)
	preflight.Header.Set("Origin", "https://spa.test")
	preflight.Header.Set("Access-Control-Request-Method", http.MethodGet)

	for name, req := range map[string]*http.Request{"excluded": excluded, "preflight": preflight} {
		upstream = nil
		req.Header.Set("X-User-Email", "admin@example.test")
		req.Header.Set("X-Forwarded-User", "admin")
		req.Header.Set("X-Request-Id", "kept")
		plugin.ServeHTTP(httptest.NewRecorder(), req)

		if upstream == nil {
			t.Fatalf("%s: request not forwarded", name)
		}
		for _, header := range []string{"X-User-Email", "X-Forwarded-User"} {
			if got := upstream.Get(header); got != "" {
				t.Errorf("%s: client %s reached upstream: %q", name, header, got)
			}
		}
		if upstream.Get("X-Request-Id") != "kept" {
			t.Errorf("%s: unrelated header removed", name)
		}
	}
}
