package traefikoidc

// Shared plugin construction helper.

import (
	"context"
	"net/http"
	"testing"
)

// newR154TestPlugin returns a middleware instance with a real session manager.
func newR154TestPlugin(t *testing.T) *TraefikOidc {
	t.Helper()
	config := CreateConfig()
	config.ProviderURL = "https://provider.example.com"
	config.ClientID = "test-client-id"
	config.ClientSecret = "test-secret"
	config.SessionEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	config.CallbackURL = "/callback"

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	oidc, err := NewWithContext(context.Background(), config, next, "test")
	if err != nil {
		t.Fatalf("failed to create middleware: %v", err)
	}
	t.Cleanup(func() { _ = oidc.Close() })
	return oidc
}
