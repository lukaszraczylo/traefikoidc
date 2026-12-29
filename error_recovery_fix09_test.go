package traefikoidc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// newFix09HalfOpenBreaker returns a breaker tripped by one server failure and past Timeout, so the
// next call probes half-open.
func newFix09HalfOpenBreaker(t *testing.T) *CircuitBreaker {
	t.Helper()
	cb := NewCircuitBreaker(CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      100 * time.Millisecond,
		ResetTimeout: 50 * time.Millisecond,
	}, NewLogger("error"))

	if err := cb.ExecuteWithContext(context.Background(), func() error {
		return &HTTPError{StatusCode: 500, Message: "downstream unavailable"}
	}); err == nil {
		t.Fatal("expected the tripping call to return its own error")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("setup: expected circuit open after the tripping failure, got %v", circuitBreakerStateToString(cb.GetState()))
	}

	time.Sleep(150 * time.Millisecond) // past Timeout: next call probes half-open
	return cb
}

// A terminal client error (4xx other than 429, such as invalid_grant) is a per-user problem and
// must not reopen a half-open breaker.
func TestCircuitBreakerHalfOpenTerminalClientErrorStaysHalfOpen(t *testing.T) {
	cb := newFix09HalfOpenBreaker(t)

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &HTTPError{StatusCode: 400, Message: "invalid_grant"}
	})
	if err == nil {
		t.Fatal("expected the probe's own error to be returned to the caller")
	}
	if cb.GetState() != CircuitBreakerHalfOpen {
		t.Fatalf("a terminal client 4xx must not reopen a half-open circuit, got %v", circuitBreakerStateToString(cb.GetState()))
	}

	// Past resetTimeout since half-open entry, so a success can close the circuit.
	time.Sleep(60 * time.Millisecond)

	if err := cb.ExecuteWithContext(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("expected the closing probe to succeed, got %v", err)
	}
	if cb.GetState() != CircuitBreakerClosed {
		t.Fatalf("expected circuit to close after a half-open success following the ignored client error, got %v", circuitBreakerStateToString(cb.GetState()))
	}
}

// 429 means the service is overloaded and reopens a half-open circuit.
func TestCircuitBreakerHalfOpenRateLimitReopens(t *testing.T) {
	cb := newFix09HalfOpenBreaker(t)

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &HTTPError{StatusCode: 429, Message: "rate limited"}
	})
	if err == nil {
		t.Fatal("expected the probe's own error to be returned to the caller")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("a 429 must still reopen a half-open circuit, got %v", circuitBreakerStateToString(cb.GetState()))
	}
}

// A network error reopens a half-open circuit.
func TestCircuitBreakerHalfOpenNetworkErrorReopens(t *testing.T) {
	cb := newFix09HalfOpenBreaker(t)

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	})
	if err == nil {
		t.Fatal("expected the probe's own error to be returned to the caller")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("a network error must still reopen a half-open circuit, got %v", circuitBreakerStateToString(cb.GetState()))
	}
}

// Terminal client errors never trip a Closed breaker either; a later 5xx still opens it.
func TestCircuitBreakerClosedTerminalClientErrorStaysClosed(t *testing.T) {
	cb := NewCircuitBreaker(CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      100 * time.Millisecond,
		ResetTimeout: 50 * time.Millisecond,
	}, NewLogger("error"))

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &HTTPError{StatusCode: 400, Message: "invalid_grant"}
	})
	if err == nil {
		t.Fatal("expected the probe's own error to be returned to the caller")
	}
	if cb.GetState() != CircuitBreakerClosed {
		t.Fatalf("a terminal client 4xx must not trip a closed circuit, got %v", circuitBreakerStateToString(cb.GetState()))
	}

	err = cb.ExecuteWithContext(context.Background(), func() error {
		return &HTTPError{StatusCode: 500, Message: "downstream unavailable"}
	})
	if err == nil {
		t.Fatal("expected the tripping call to return its own error")
	}
	if cb.GetState() != CircuitBreakerOpen {
		t.Fatalf("a genuine 5xx must still open a closed circuit, got %v", circuitBreakerStateToString(cb.GetState()))
	}
}
