package traefikoidc

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Rejections while the circuit is open must not call RecordFailure: it sets lastFailureTime, the
// Open to HalfOpen timer, so steady traffic would keep the breaker Open forever.
func TestCircuitBreakerOpenRejectionsDoNotExtendOpenWindow(t *testing.T) {
	cb := NewCircuitBreaker(CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      50 * time.Millisecond,
		ResetTimeout: 30 * time.Second,
	}, NewLogger("error"))

	if err := cb.ExecuteWithContext(context.Background(), func() error {
		return errors.New("boom")
	}); err == nil {
		t.Fatal("expected the tripping call to return its own error")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("expected circuit to be open after the tripping failure, got %v", circuitBreakerStateToString(cb.GetState()))
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	admitted := false
	for time.Now().Before(deadline) {
		callErr := cb.ExecuteWithContext(context.Background(), func() error {
			return nil
		})
		if callErr == nil {
			admitted = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if !admitted {
		t.Fatal("expected a probe to be admitted once Timeout elapsed with no real failure in between; open-circuit rejections must not re-arm the open timer")
	}
}

// An open-circuit rejection still counts in total_failures, without touching the open timer.
func TestCircuitBreakerOpenRejectionStillCountedInMetrics(t *testing.T) {
	cb := NewCircuitBreaker(CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      time.Hour,
		ResetTimeout: time.Hour,
	}, NewLogger("error"))

	if err := cb.ExecuteWithContext(context.Background(), func() error {
		return errors.New("boom")
	}); err == nil {
		t.Fatal("expected the tripping call to return its own error")
	}

	if err := cb.ExecuteWithContext(context.Background(), func() error {
		t.Fatal("fn must not be called while the circuit is open")
		return nil
	}); err == nil {
		t.Fatal("expected the rejected call to return an error")
	}

	metrics := cb.GetBaseMetrics()
	totalFailures := metrics["total_failures"].(int64)
	if totalFailures != 2 {
		t.Errorf("total_failures = %d, want 2 (1 real failure + 1 open rejection)", totalFailures)
	}
}
