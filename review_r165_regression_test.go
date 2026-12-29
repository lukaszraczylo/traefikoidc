package traefikoidc

import (
	"sync/atomic"
	"testing"
)

// OnTaskStart enforces maxConcurrent atomically, so concurrent starts cannot exceed the cap.
func TestR165_ConcurrentTaskCapIsHard(t *testing.T) {
	reg := GetGlobalTaskRegistry()
	prevMax := atomic.LoadInt32(&reg.cb.maxConcurrent)
	defer atomic.StoreInt32(&reg.cb.maxConcurrent, prevMax)
	atomic.StoreInt32(&reg.cb.maxConcurrent, 5)

	const max = int32(5)
	const attempts = 25 // far above max

	for i := 0; i < attempts; i++ {
		reg.cb.OnTaskStart("r165-cap-task") // return value ignored
	}

	got := atomic.LoadInt32(&reg.cb.concurrentTasks)
	if got > max {
		t.Fatalf("concurrency cap is not hard: after %d starts concurrentTasks = %d, want <= %d", attempts, got, max)
	}

	// Release the slots so the shared counter returns to baseline.
	for i := int32(0); i < got; i++ {
		reg.cb.OnTaskComplete("r165-cap-task")
	}
}
