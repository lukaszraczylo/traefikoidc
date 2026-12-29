package traefikoidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Retry runs inside the circuit breaker, so one logical call counts as one failure.
func TestExecuteWithRecovery_RetryCountsOnce(t *testing.T) {
	logger := newNoOpLogger()
	mgr := &ErrorRecoveryManager{
		circuitBreakers: map[string]*CircuitBreaker{
			"svc": NewCircuitBreaker(CircuitBreakerConfig{
				MaxFailures:  2,
				Timeout:      time.Second,
				ResetTimeout: time.Second,
			}, logger),
		},
		retryExecutor: NewRetryExecutor(RetryConfig{
			MaxAttempts:     2,
			InitialDelay:    time.Millisecond,
			MaxDelay:        time.Millisecond,
			BackoffFactor:   1,
			EnableJitter:    false,
			RetryableErrors: []string{"boom"},
		}, logger),
		gracefulDegradation: NewGracefulDegradation(DefaultGracefulDegradationConfig(), logger),
		logger:              logger,
	}
	t.Cleanup(mgr.Close)

	_ = mgr.ExecuteWithRecovery(context.Background(), "svc", func() error {
		return errors.New("boom")
	})

	cb := mgr.circuitBreakers["svc"]
	if got := cb.failures; got != 1 {
		t.Fatalf("one logical call with an internal retry must record exactly one circuit failure, got %d (circuit opened prematurely per retry attempt)", got)
	}
}

// stripAuthorizationHeader also strips a client Authorization header on the cookie path, not only
// on the bearer path.
func TestCookiePath_StripsInboundAuthorization(t *testing.T) {
	var captured http.Header
	oidc := &TraefikOidc{
		next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			captured = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
		}),
		logger:                   newNoOpLogger(),
		minimalHeaders:           true,
		stripAuthorizationHeader: true,
	}

	req := httptest.NewRequest(http.MethodGet, "/app", nil)
	req.Header.Set("Authorization", "Bearer unrelated-downstream-token")
	rw := httptest.NewRecorder()

	p := &principal{
		Source:     sourceSession,
		Identifier: "user@example.com",
	}

	oidc.forwardAuthorized(rw, req, p)

	if v := captured.Get("Authorization"); v != "" {
		t.Fatalf("cookie/session path must strip the inbound Authorization header, but downstream received %q", v)
	}
}
