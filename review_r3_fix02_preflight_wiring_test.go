package traefikoidc

// These tests build the plugin through NewWithContext, so they fail if the
// AllowUnauthenticatedPreflight wiring is dropped. Struct-literal tests set the field directly and
// cannot.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// buildFIX02PreflightTestPlugin builds through NewWithContext and counts calls to next.
func buildFIX02PreflightTestPlugin(t *testing.T, allowPreflight bool) (*TraefikOidc, *int32) {
	t.Helper()

	var nextCalled int32
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&nextCalled, 1)
		w.Header().Set("Access-Control-Allow-Origin", "https://frontend.example.com")
		w.WriteHeader(http.StatusNoContent)
		_, _ = w.Write([]byte("protected-backend-body"))
	})

	config := CreateConfig()
	config.ProviderURL = "https://provider.example.com"
	config.ClientID = "test-client-id"
	config.ClientSecret = "test-secret"
	config.SessionEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	config.CallbackURL = "/callback"
	config.AllowUnauthenticatedPreflight = allowPreflight

	oidc, err := NewWithContext(context.Background(), config, next, "test")
	if err != nil {
		t.Fatalf("failed to build plugin via NewWithContext: %v", err)
	}
	t.Cleanup(func() { _ = oidc.Close() })

	// Publish metadata and close initComplete as a successful discovery would, so no live provider
	// is needed.
	oidc.metadataMu.Lock()
	oidc.issuerURL = config.ProviderURL
	oidc.authURL = config.ProviderURL + "/auth"
	oidc.metadataMu.Unlock()
	select {
	case <-oidc.initComplete:
		// already closed by the metadata goroutine
	default:
		close(oidc.initComplete)
	}

	return oidc, &nextCalled
}

// newFIX02PreflightRequest is a CORS preflight: OPTIONS with Origin and
// Access-Control-Request-Method, no cookie.
func newFIX02PreflightRequest() *http.Request {
	req := httptest.NewRequest(http.MethodOptions, "https://example.com/protected", nil)
	req.Header.Set("Origin", "https://frontend.example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	return req
}

// With the flag on, a preflight reaches next and its response body is discarded, so a forged
// OPTIONS cannot read a protected body.
func TestFIX02_AllowUnauthenticatedPreflightWiring_Enabled(t *testing.T) {
	oidc, nextCalled := buildFIX02PreflightTestPlugin(t, true)

	rw := httptest.NewRecorder()
	oidc.ServeHTTP(rw, newFIX02PreflightRequest())

	if got := atomic.LoadInt32(nextCalled); got != 1 {
		t.Fatalf("expected next to be called exactly once for an allowed CORS preflight, got %d", got)
	}
	if body := rw.Body.String(); body != "" {
		t.Fatalf("expected the preflight response body to be discarded, got %q", body)
	}
	if rw.Code != http.StatusNoContent {
		t.Fatalf("expected next's status (204) to still be forwarded, got %d", rw.Code)
	}
}

// With default config the same request is not bypassed: redirect to login, next not called.
func TestFIX02_AllowUnauthenticatedPreflightWiring_DefaultRequiresAuth(t *testing.T) {
	oidc, nextCalled := buildFIX02PreflightTestPlugin(t, false)

	rw := httptest.NewRecorder()
	oidc.ServeHTTP(rw, newFIX02PreflightRequest())

	if got := atomic.LoadInt32(nextCalled); got != 0 {
		t.Fatalf("expected next NOT to be called without the preflight opt-in, got %d calls", got)
	}
	if rw.Code != http.StatusFound && rw.Code != http.StatusSeeOther {
		t.Fatalf("expected the unauthenticated request to be redirected into the auth flow, got %d", rw.Code)
	}
}
