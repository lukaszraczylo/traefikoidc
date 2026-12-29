package traefikoidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A DCR secret that expired, or is within the 5-minute buffer, is re-registered on metadata
// refresh.
func TestR181_DCRReRegistersWhenSecretExpired(t *testing.T) {
	var regCount atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ClientRegistrationResponse{
			ClientID:              "reg-client",
			ClientSecret:          "reg-secret",
			ClientSecretExpiresAt: time.Now().Add(time.Hour).Unix(),
		})
	}))
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tObj := &TraefikOidc{
		logger:      GetSingletonNoOpLogger(),
		httpClient:  ts.Client(),
		ctx:         ctx,
		providerURL: ts.URL,
		dcrConfig: &DynamicClientRegistrationConfig{
			Enabled: true,
			ClientMetadata: &ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/callback"},
			},
		},
	}

	md := &ProviderMetadata{
		Issuer:          ts.URL,
		RegistrationURL: ts.URL,
	}

	// Installs a client with a 1h secret.
	tObj.updateMetadataEndpoints(md)
	if got := regCount.Load(); got != 1 {
		t.Fatalf("expected one registration on first refresh, got %d", got)
	}
	if tObj.clientID == "" {
		t.Fatal("expected DCR to have installed a client ID")
	}
	if tObj.dcrRegistrationNeeded() {
		t.Fatal("a freshly registered, non-expired secret must not need re-registration")
	}

	// The secret lapses.
	tObj.metadataMu.Lock()
	tObj.clientSecretExpiresAt = time.Now().Add(-time.Hour).Unix()
	tObj.metadataMu.Unlock()

	// The next refresh re-registers.
	tObj.updateMetadataEndpoints(md)
	if got := regCount.Load(); got != 2 {
		t.Errorf("expired DCR secret must be re-registered on refresh: got %d registrations, want 2", got)
	}

	// exp=0 keeps the client.
	tObj.metadataMu.Lock()
	tObj.clientSecretExpiresAt = 0
	tObj.metadataMu.Unlock()
	if tObj.dcrRegistrationNeeded() {
		t.Error("a non-expiring secret (client_secret_expires_at = 0) must keep the installed client")
	}
}
