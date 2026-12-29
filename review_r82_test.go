package traefikoidc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A discovery document without authorization or token endpoint is rejected at startup.
func TestMetadataDiscovery_RequiresEndpoints(t *testing.T) {
	mc := NewMetadataCacheWithLogger(nil, newNoOpLogger())

	// The issuer matches, so only the missing endpoints can reject it.
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"issuer": serverURL})
	}))
	defer server.Close()
	serverURL = server.URL

	_, err := mc.GetProviderMetadata(context.Background(), server.URL, server.Client())
	if err == nil {
		t.Fatalf("expected error on an incomplete discovery document")
	}
	if !strings.Contains(err.Error(), "missing required endpoints") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// A single-use code exchange is not retried on timeout: the provider may have consumed the code.
func TestRetryExecutor_SingleUse_DoesNotRetryTimeout(t *testing.T) {
	cfg := DefaultRetryConfig()
	cfg.MaxAttempts = 3
	cfg.EnableJitter = false
	cfg.InitialDelay = time.Millisecond
	cfg.MaxDelay = time.Millisecond

	re := NewRetryExecutor(cfg, newNoOpLogger())
	calls := 0
	err := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		return errors.New("Post https://idp.example.com/token: context deadline exceeded (Client.Timeout)")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if calls != 1 {
		t.Fatalf("expected single-use request to NOT retry a timeout, got %d calls", calls)
	}
}

// It is retried when nothing was sent (connection refused). The failure is a *net.OpError, the
// only type this match accepts.
func TestRetryExecutor_SingleUse_RetriesPreSendError(t *testing.T) {
	cfg := DefaultRetryConfig()
	cfg.MaxAttempts = 3
	cfg.EnableJitter = false
	cfg.InitialDelay = time.Millisecond
	cfg.MaxDelay = time.Millisecond

	re := NewRetryExecutor(cfg, newNoOpLogger())
	calls := 0
	err := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		if calls < 3 {
			return &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: errors.New("connect: connection refused"),
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected success after retrying a connection-refused error, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 attempts for a pre-send error, got %d", calls)
	}
}
