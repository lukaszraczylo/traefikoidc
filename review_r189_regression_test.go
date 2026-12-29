package traefikoidc

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// globalPerformHealthChecks can run from several goroutines, so the pass must be serialized.
func TestR189_GlobalHealthCheckPassIsSerialized(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultGracefulDegradationConfig()

	gd := NewGracefulDegradation(config, logger)
	defer gd.Close()

	var active, maxActive int64
	gd.RegisterHealthCheck("svc", func() bool {
		cur := atomic.AddInt64(&active, 1)
		for {
			m := atomic.LoadInt64(&maxActive)
			if cur <= m || atomic.CompareAndSwapInt64(&maxActive, m, cur) {
				break
			}
		}
		// Widen the window for overlap.
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt64(&active, -1)
		return true
	})

	// Register directly: async registration timing does not matter.
	gdInstances.Lock()
	gdInstances.set[gd] = struct{}{}
	gdInstances.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			globalPerformHealthChecks()
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt64(&maxActive); got != 1 {
		t.Fatalf("health check ran with peak concurrency %d; want 1 (global pass must be serialized)", got)
	}
}
