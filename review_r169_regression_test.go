package traefikoidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Discovery without jwks_uri is rejected (required by OIDC Discovery 1.0).
func TestR169_DiscoveryRequiresJwksURI(t *testing.T) {
	mc := NewMetadataCacheWithLogger(nil, newNoOpLogger())

	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                 serverURL,
			"authorization_endpoint": serverURL + "/authorize",
			"token_endpoint":         serverURL + "/token",
			// no jwks_uri
		})
	}))
	defer server.Close()
	serverURL = server.URL

	_, err := mc.GetProviderMetadata(context.Background(), server.URL, server.Client())
	if err == nil {
		t.Fatalf("expected error on a discovery document missing jwks_uri")
	}
	if !strings.Contains(err.Error(), "missing required endpoints") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// A document with auth, token and jwks_uri passes.
func TestR169_DiscoveryAcceptsComplete(t *testing.T) {
	mc := NewMetadataCacheWithLogger(nil, newNoOpLogger())

	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                 serverURL,
			"authorization_endpoint": serverURL + "/authorize",
			"token_endpoint":         serverURL + "/token",
			"jwks_uri":               serverURL + "/jwks",
		})
	}))
	defer server.Close()
	serverURL = server.URL

	if _, err := mc.GetProviderMetadata(context.Background(), server.URL, server.Client()); err != nil {
		t.Fatalf("complete discovery document should be accepted: %v", err)
	}
}
