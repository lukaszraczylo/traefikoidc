package traefikoidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A permanent 4xx that mentions "certificate" is not retried: the HTTP status is classified before
// the text.
func TestR157_Retry4xxWithCertWordNotRetried(t *testing.T) {
	re := NewRetryExecutor(RetryConfig{
		MaxAttempts:     3,
		InitialDelay:    time.Millisecond,
		MaxDelay:        2 * time.Millisecond,
		BackoffFactor:   1,
		EnableJitter:    false,
		RetryableErrors: []string{"timeout", "temporary failure"},
	}, GetSingletonNoOpLogger())

	var calls int32
	err := re.ExecuteWithContext(context.Background(), func() error {
		atomic.AddInt32(&calls, 1)
		// Permanent 4xx with a certificate keyword.
		return &HTTPError{StatusCode: 400, Message: "invalid_grant: certificate mismatch"}
	})
	if err == nil {
		t.Fatal("expected the HTTPError to be returned")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("permanent 4xx mentioning 'certificate' must not be retried; got %d calls (want 1)", n)
	}
}

// Finished goroutines are removed from the manager's map.
func TestR157_GoroutineManagerPrunesFinished(t *testing.T) {
	gm := NewGoroutineManager(GetSingletonNoOpLogger())
	defer func() { _ = gm.Shutdown(time.Second) }()

	const n = 8
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("worker-%d", i)
		gm.StartGoroutine(name, func(ctx context.Context) {}) // returns at once
	}

	// Wait until all have finished.
	deadline := time.Now().Add(5 * time.Second)
	for {
		allDone := true
		for _, st := range gm.GetStatus() {
			if st.Running {
				allDone = false
			}
		}
		if allDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for goroutines to finish")
		}
		time.Sleep(time.Millisecond)
	}

	// The map is pruned.
	if got := len(gm.GetStatus()); got > 0 {
		t.Errorf("finished goroutines should be pruned from the map; got %d stale entries", got)
	}
}

// After DCR the runtime uses the registered token_endpoint_auth_method, not the static
// ClientAuthMethod.
func TestR157_DCRReconcilesClientAuthMethod(t *testing.T) {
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
				TokenEndpointAuthMethod: "client_secret_basic",
			},
		},
		clientAuthMethod: "client_secret_post", // static default
	}

	tObj.performDynamicClientRegistration()

	if got := tObj.clientAuthMethod; got != "client_secret_basic" {
		t.Errorf("runtime clientAuthMethod should follow the DCR-registered method; got %q, want client_secret_basic", got)
	}
}
