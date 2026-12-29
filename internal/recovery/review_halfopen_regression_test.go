package recovery

import (
	"context"
	"errors"
	"testing"
	"time"
)

// SuccessThreshold above MaxRequests: each completed probe must release its
// slot, else the circuit stays half-open forever.
func TestCircuitBreaker_HalfOpenRecoversWhenSuccessThresholdExceedsMaxRequests(t *testing.T) {
	config := CircuitBreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 3,
		Timeout:          50 * time.Millisecond,
		MaxRequests:      1,
	}
	cb := NewCircuitBreaker(config, &mockLogger{})

	if err := cb.ExecuteWithContext(context.Background(), func() error {
		return errors.New("fail")
	}); err == nil {
		t.Fatal("expected error from failed execution")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("expected open after failure, got %s", cb.GetState())
	}

	time.Sleep(70 * time.Millisecond)

	// One probe at a time (MaxRequests is 1).
	for i := 0; i < config.SuccessThreshold; i++ {
		err := cb.ExecuteWithContext(context.Background(), func() error {
			return nil
		})
		if err != nil {
			t.Fatalf("successful execution %d returned error: %v (state %s)", i, err, cb.GetState())
		}
	}

	if cb.GetState() != CircuitBreakerClosed {
		t.Fatalf("expected circuit to close after %d half-open successes, got %s",
			config.SuccessThreshold, cb.GetState())
	}
}
