package traefikoidc

import (
	"sync/atomic"
	"testing"
	"time"
)

// A panic in a background task must be recovered and the periodic loop must keep running.
func TestReview_BackgroundTaskRecoversFromPanic(t *testing.T) {
	ResetGlobalTaskRegistry()
	defer ResetGlobalTaskRegistry()

	var runCount int32
	logger := newNoOpLogger()
	task := NewBackgroundTask("review-recover-task", 40*time.Millisecond, func() {
		n := atomic.AddInt32(&runCount, 1)
		if n == 1 {
			panic("review: first run panics")
		}
	}, logger)
	task.Start()
	defer task.Stop()

	// Several intervals past the panic.
	time.Sleep(GetTestDuration(250 * time.Millisecond))

	if got := atomic.LoadInt32(&runCount); got < 2 {
		t.Fatalf("Background task should have recovered and continued running after the panic; runCount=%d", got)
	}
}
