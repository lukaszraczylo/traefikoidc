package resilience

import (
	"math"
	"strconv"
	"testing"
	"time"
)

// A HalfOpenMaxRequests above MaxInt32 must not wrap negative and reject the
// first probe. The sleep waits out the open Timeout.
func TestHalfOpenProbeLargeHalfOpenMaxRequests(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("int cannot exceed MaxInt32 on this platform")
	}
	cb := NewCircuitBreaker(&CircuitBreakerConfig{
		MaxFailures:         1,
		Timeout:             time.Millisecond,
		HalfOpenMaxRequests: math.MaxInt32 + 1,
		ResetTimeout:        time.Second,
	})
	cb.RecordFailure()
	if cb.GetState() != StateOpen {
		t.Fatalf("state = %v, want open after MaxFailures", cb.GetState())
	}
	time.Sleep(20 * time.Millisecond)
	if !cb.AllowRequest() {
		t.Fatal("first half-open probe rejected although HalfOpenMaxRequests is large")
	}
}
