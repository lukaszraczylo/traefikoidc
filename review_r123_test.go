package traefikoidc

import (
	"net/http/httptest"
	"testing"
)

// A real status that is neither 5xx nor 429 wins over retryable words in the message.
func TestRetryExecutor_Terminal4xxNotRetriedByMessage(t *testing.T) {
	re := NewRetryExecutor(RetryConfig{RetryableErrors: []string{"timeout"}}, GetSingletonNoOpLogger())

	if re.isRetryableError(&HTTPError{StatusCode: 400, Message: "invalid grant: token timeout"}) {
		t.Fatal("terminal 400 with a retryable-looking body must NOT be classified retryable")
	}
	if !re.isRetryableError(&HTTPError{StatusCode: 503, Message: "timeout"}) {
		t.Fatal("503 must remain retryable")
	}
	// For status 0 (message carrier) the substring scan still applies.
	if !re.isRetryableError(&HTTPError{StatusCode: 0, Message: "request timeout"}) {
		t.Fatal("status-0 message carrier with a retryable word must remain retryable")
	}
}

// Enabled HSTS with max-age <= 0 is rejected: max-age=0 tells the browser to remove the policy
// (RFC 6797 6.1).
func validTestConfig() *Config {
	cfg := CreateConfig()
	cfg.ProviderURL = "https://auth.example.com"
	cfg.CallbackURL = "/callback"
	cfg.ClientID = "test-client"
	cfg.ClientSecret = "test-client-secret"
	cfg.SessionEncryptionKey = "test-encryption-key-32-bytes-long!!"
	return cfg
}

func TestConfigValidate_RejectsNonPositiveHSTSMaxAge(t *testing.T) {
	cfg := validTestConfig()
	cfg.SecurityHeaders.StrictTransportSecurity = true
	cfg.SecurityHeaders.StrictTransportSecurityMaxAge = 3
	if err := cfg.Validate(); err != nil {
		t.Fatalf("positive max-age must validate: %v", err)
	}

	for _, bad := range []int{0, -1} {
		cfg := validTestConfig()
		cfg.SecurityHeaders.StrictTransportSecurity = true
		cfg.SecurityHeaders.StrictTransportSecurityMaxAge = bad
		if err := cfg.Validate(); err == nil {
			t.Fatalf("max-age=%d with HSTS enabled must fail validation", bad)
		}
	}
}

// Validate must apply env fallbacks (REDIS_ENABLED) before gating on Redis.Enabled, or the address
// check is skipped and Redis silently falls back to memory.
func TestConfigValidate_RedisEnvAppliedBeforeValidate(t *testing.T) {
	t.Setenv("REDIS_ENABLED", "true")
	t.Setenv("REDIS_ADDRESS", "")

	cfg := validTestConfig()
	cfg.Redis = &RedisConfig{}
	if err := cfg.Validate(); err == nil {
		t.Fatal("env-enabled Redis with an empty address must fail validation")
	}

	// The same env config with an address passes.
	t.Setenv("REDIS_ADDRESS", "redis://127.0.0.1:6379")
	cfg = validTestConfig()
	cfg.Redis = &RedisConfig{}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("env-enabled Redis with an address must validate: %v", err)
	}
}

// The redirect-count reset on hitting the limit must be saved, or the user stays on 508 for the
// whole session.
func TestValidateRedirectCount_PersistsReset(t *testing.T) {
	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		0,
		NewLogger("error"),
	)
	if err != nil {
		t.Fatalf("session manager: %v", err)
	}
	defer sessionManager.Shutdown()

	tOidc := &TraefikOidc{
		logger:         GetSingletonNoOpLogger(),
		sessionManager: sessionManager,
	}

	req := httptest.NewRequest("GET", "/", nil)
	rw := httptest.NewRecorder()
	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	defer session.returnToPoolSafely()

	// At the limit.
	session.mainSession.Values["redirect_count"] = 5

	// The limit path saves the reset.
	if err := tOidc.validateRedirectCount(session, rw, req); err == nil {
		t.Fatal("validateRedirectCount must return an error when the limit is reached")
	}

	// The reset is in the response cookie.
	cookies := rw.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("validateRedirectCount must emit a session cookie carrying the reset")
	}

	// The next request sees the reset counter.
	afterReq := httptest.NewRequest("GET", "/", nil)
	afterReq.Header.Set("Cookie", cookies[0].String())
	afterSess, err := sessionManager.GetSession(afterReq)
	if err != nil {
		t.Fatalf("get after session: %v", err)
	}
	defer afterSess.returnToPoolSafely()

	if c := afterSess.GetRedirectCount(); c != 0 {
		t.Fatalf("reset must be persisted (next request starts at 0), got %d", c)
	}
}
