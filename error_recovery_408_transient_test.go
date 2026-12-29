package traefikoidc

import (
	"context"
	"testing"
)

// isTerminalClientError must treat HTTP 408 as transient, as token_validation_rs.go,
// bearer_auth.go and internal/recovery do. Otherwise a burst of token-endpoint 408s never opens
// the refresh circuit breaker.
func TestIsTerminalClientError408IsTransient(t *testing.T) {
	err := &HTTPError{StatusCode: 408, Message: "request timeout"}
	if isTerminalClientError(err) {
		t.Fatal("408 Request Timeout must be treated as transient (like 429), not a terminal client error")
	}
}

// A 408 probe result reopens a half-open breaker, like 429.
func TestCircuitBreakerHalfOpenRequestTimeoutReopens(t *testing.T) {
	cb := newFix09HalfOpenBreaker(t)

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &HTTPError{StatusCode: 408, Message: "request timeout"}
	})
	if err == nil {
		t.Fatal("expected the probe's own error to be returned to the caller")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("a 408 must still reopen a half-open circuit like 429, got %v", circuitBreakerStateToString(cb.GetState()))
	}
}
