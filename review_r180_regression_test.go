package traefikoidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and OIDC_PROVIDER_URL are env fallbacks applied before
// Validate's required-field checks.
func TestR180_OIDCEnvFallback_PopulatesEmptyFields(t *testing.T) {
	t.Setenv("OIDC_PROVIDER_URL", "https://auth.example.com")
	t.Setenv("OIDC_CLIENT_ID", "env-client")
	t.Setenv("OIDC_CLIENT_SECRET", "env-secret")

	config := CreateConfig()
	// Left empty so the env fallback supplies them.
	config.CallbackURL = "/callback"
	config.SessionEncryptionKey = strings.Repeat("a", MinSessionEncryptionKeyLength)

	if err := config.Validate(); err != nil {
		t.Fatalf("Validate with env-supplied OIDC fields: expected providers to be filled by env, got error: %v", err)
	}
	if config.ProviderURL != "https://auth.example.com" {
		t.Errorf("ProviderURL should come from OIDC_PROVIDER_URL; got %q", config.ProviderURL)
	}
	if config.ClientID != "env-client" {
		t.Errorf("ClientID should come from OIDC_CLIENT_ID; got %q", config.ClientID)
	}
	if config.ClientSecret != "env-secret" {
		t.Errorf("ClientSecret should come from OIDC_CLIENT_SECRET; got %q", config.ClientSecret)
	}
}

// Explicit config wins over env.
func TestR180_OIDCEnvFallback_ConfigTakesPrecedence(t *testing.T) {
	t.Setenv("OIDC_CLIENT_ID", "env-client")
	t.Setenv("OIDC_PROVIDER_URL", "https://env.example.com")

	config := CreateConfig()
	config.ClientID = "static-client"
	config.ProviderURL = "https://static.example.com"
	config.CallbackURL = "/callback"
	config.SessionEncryptionKey = strings.Repeat("a", MinSessionEncryptionKeyLength)

	config.ApplyEnvFallbacks()
	if config.ClientID != "static-client" {
		t.Errorf("explicit ClientID must take precedence over env; got %q", config.ClientID)
	}
	if config.ProviderURL != "https://static.example.com" {
		t.Errorf("explicit ProviderURL must take precedence over env; got %q", config.ProviderURL)
	}
}

// A request rejected by an open circuit breaker counts as a failure in GetBaseMetrics.
func TestR180_CircuitBreakerOpenRejectionCountedAsFailure(t *testing.T) {
	cb := NewCircuitBreaker(DefaultCircuitBreakerConfig(), NewLogger("error"))
	// Open, with the open timer not elapsed.
	cb.state = CircuitBreakerOpen
	cb.openedAt = time.Now()

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return errors.New("should not be called")
	})
	if err == nil || !strings.Contains(err.Error(), "circuit breaker is open") {
		t.Fatalf("expected 'circuit breaker is open', got: %v", err)
	}

	metrics := cb.GetBaseMetrics()
	totalRequests := metrics["total_requests"].(int64)
	totalFailures := metrics["total_failures"].(int64)

	if totalRequests != 1 {
		t.Errorf("total_requests = %d, want 1", totalRequests)
	}
	if totalFailures != 1 {
		t.Errorf("open-rejection must be counted as a failure: total_failures = %d, want 1", totalFailures)
	}
}

// The DCR write of clientAssertion holds metadataMu, which readers (clientCredentials) use. Needs
// -race.
func TestR180_DCRAssertionWriteHoldsMetadataLock(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ClientRegistrationResponse{
			ClientID:     "reg-client",
			ClientSecret: "reg-secret",
		})
	}))
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tObj := &TraefikOidc{
		logger:          GetSingletonNoOpLogger(),
		httpClient:      ts.Client(),
		ctx:             ctx,
		providerURL:     ts.URL,
		registrationURL: ts.URL,
		dcrConfig: &DynamicClientRegistrationConfig{
			Enabled: true,
			ClientMetadata: &ClientRegistrationMetadata{
				RedirectURIs:            []string{"https://example.com/callback"},
				TokenEndpointAuthMethod: "private_key_jwt",
			},
		},
		clientAuthMethod: "client_secret_post",
		dcrClientAssertionBuilder: func() (*ClientAssertionSigner, error) {
			return &ClientAssertionSigner{}, nil
		},
	}

	var wg sync.WaitGroup
	// Readers snapshot client credentials under RLock.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50000; j++ {
				tObj.clientCredentials()
			}
		}()
	}
	for i := 0; i < 300; i++ {
		// Reset under the lock so the reset is not the race.
		tObj.metadataMu.Lock()
		tObj.clientAssertion = nil
		tObj.metadataMu.Unlock()
		tObj.performDynamicClientRegistration()
	}
	wg.Wait()

	if tObj.clientID == "" {
		t.Fatalf("expected DCR to have installed a client id")
	}
}
