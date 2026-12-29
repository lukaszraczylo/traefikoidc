package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// --- allowOpaqueTokens requires a client secret ---

// buildValidPrivateKeyJWTConfig is valid without a client secret.
func buildValidPrivateKeyJWTConfig() *Config {
	return &Config{
		ProviderURL:      "https://provider.example.com",
		CallbackURL:      "/callback",
		ClientID:         "client-1",
		ClientAuthMethod: "private_key_jwt",
		ClientAssertionPrivateKey: `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCwduphekeyz
-----END PRIVATE KEY-----`,
		ClientAssertionKeyID: "kid-1",
		SessionEncryptionKey: "01234567890123456789012345678901",
		RateLimit:            MinRateLimit,
		LogLevel:             "error",
	}
}

// Opaque tokens are introspected with client_secret_basic, so allowOpaqueTokens without a secret
// is rejected.
func TestConfig_AllowOpaqueTokensRequiresSecret(t *testing.T) {
	cfg := buildValidPrivateKeyJWTConfig()
	cfg.AllowOpaqueTokens = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected allowOpaqueTokens without clientSecret to fail validation")
	}
}

func TestConfig_AllowOpaqueTokensWithSecret_Valid(t *testing.T) {
	cfg := buildValidPrivateKeyJWTConfig()
	cfg.AllowOpaqueTokens = true
	cfg.ClientSecret = "a-secret"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("allowOpaqueTokens with a client secret should validate, got %v", err)
	}
}

// --- bearer rejections must not be cached ---

func TestWriteBearerError_CacheControlNoStore(t *testing.T) {
	oidc := &TraefikOidc{logger: NewLogger("error")}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()

	oidc.writeBearerError(rw, req, newBearerError(bearerErrThrottled, "rate limited"))

	if got := rw.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on bearer error, got %q", got)
	}
	if rw.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rw.Code)
	}
}

// --- bearerFailureTracker bounds its per-IP map ---

func TestBearerFailureTracker_PruneStaleEntries(t *testing.T) {
	tr := newBearerFailureTracker(20, 60*time.Second, 60*time.Second)

	// More than the sweep threshold, all stale.
	for i := 0; i < defaultBearerEntrySweepThreshold+100; i++ {
		tr.entries[ipKey(i)] = &bearerFailureEntry{
			firstFailureAt: time.Now().Add(-10 * time.Minute),
			penaltyUntil:   time.Now().Add(-5 * time.Minute),
			count:          1,
		}
	}

	tr.recordFailure("fresh-ip")

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if n := len(tr.entries); n > defaultBearerEntrySweepThreshold {
		t.Fatalf("expected map to be pruned below sweep threshold, got %d entries", n)
	}
	if _, ok := tr.entries["stale-1"]; ok {
		t.Fatal("expected stale entry to be pruned")
	}
}

func ipKey(i int) string {
	return "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250)
}

// --- BackgroundTask.Stop must not hang on a blocked task ---

func TestBackgroundTask_StopReturnsForBlockedTask(t *testing.T) {
	block := make(chan struct{})
	defer close(block) // release the goroutine after the assertion
	entered := make(chan struct{})
	bt := NewBackgroundTask("blocked-task", time.Hour, func() {
		close(entered)
		<-block
	}, NewLogger("error"))

	bt.Start()

	// Stop while taskFunc is in flight, so it cannot see stopChan.
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("task never started in flight (circuit breaker denied start?)")
	}

	stopped := make(chan struct{})
	go func() {
		bt.Stop()
		close(stopped)
	}()

	// Stop returns after its 5s timeout instead of hanging.
	select {
	case <-stopped:
	case <-time.After(9 * time.Second):
		t.Fatal("BackgroundTask.Stop hung on a blocked task (old behavior waited on internalWG forever)")
	}
}
