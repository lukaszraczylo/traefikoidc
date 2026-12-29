package traefikoidc

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewGoroutineManager(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	if gm == nil {
		t.Fatal("Expected non-nil goroutine manager")
	}

	if gm.ctx == nil {
		t.Error("Expected context to be initialized")
	}

	if gm.cancel == nil {
		t.Error("Expected cancel function to be initialized")
	}

	if gm.goroutines == nil {
		t.Error("Expected goroutines map to be initialized")
	}

	if gm.logger != logger {
		t.Error("Expected logger to be set")
	}
}

func TestStartGoroutine(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	executed := atomic.Bool{}

	gm.StartGoroutine("test-goroutine", func(ctx context.Context) {
		executed.Store(true)
		<-ctx.Done() // keep alive so it is tracked while running
	})

	time.Sleep(50 * time.Millisecond)

	if !executed.Load() {
		t.Error("Expected goroutine to execute")
	}

	// A live goroutine is tracked; finished ones are pruned.
	status := gm.GetStatus()
	if len(status) != 1 {
		t.Errorf("Expected 1 goroutine in status, got %d", len(status))
	}

	if _, exists := status["test-goroutine"]; !exists {
		t.Error("Expected goroutine 'test-goroutine' in status")
	}
}

func TestStartGoroutineDuplicate(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	counter := atomic.Int32{}

	gm.StartGoroutine("duplicate-test", func(ctx context.Context) {
		counter.Add(1)
		<-ctx.Done()
	})

	time.Sleep(50 * time.Millisecond)

	gm.StartGoroutine("duplicate-test", func(ctx context.Context) {
		counter.Add(1)
	})

	time.Sleep(50 * time.Millisecond)

	if counter.Load() != 1 {
		t.Errorf("Expected counter to be 1 (duplicate should be skipped), got %d", counter.Load())
	}
}

func TestStartGoroutineContextCancellation(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	started := atomic.Bool{}
	canceled := atomic.Bool{}

	gm.StartGoroutine("cancel-test", func(ctx context.Context) {
		started.Store(true)
		<-ctx.Done()
		canceled.Store(true)
	})

	time.Sleep(50 * time.Millisecond)

	if !started.Load() {
		t.Error("Expected goroutine to start")
	}

	gm.StopGoroutine("cancel-test")

	time.Sleep(50 * time.Millisecond)

	if !canceled.Load() {
		t.Error("Expected goroutine to be canceled")
	}
}

func TestStartGoroutineWithPanic(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	executed := atomic.Bool{}

	gm.StartGoroutine("panic-test", func(ctx context.Context) {
		executed.Store(true)
		panic("test panic")
	})

	time.Sleep(100 * time.Millisecond)

	if !executed.Load() {
		t.Error("Expected goroutine to execute before panic")
	}

	status := gm.GetStatus()
	if goroutineStatus, exists := status["panic-test"]; exists {
		if goroutineStatus.Running {
			t.Error("Expected goroutine to be marked as not running after panic")
		}
	}

	counter := atomic.Int32{}
	gm.StartGoroutine("after-panic", func(ctx context.Context) {
		counter.Add(1)
	})

	time.Sleep(50 * time.Millisecond)

	if counter.Load() != 1 {
		t.Error("Expected manager to still be functional after panic recovery")
	}
}

func TestStartPeriodicTask(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	counter := atomic.Int32{}

	gm.StartPeriodicTask("periodic-test", 50*time.Millisecond, func() {
		counter.Add(1)
	})

	time.Sleep(160 * time.Millisecond)

	count := counter.Load()
	if count < 2 {
		t.Errorf("Expected periodic task to execute at least 2 times, got %d", count)
	}
}

func TestStartPeriodicTaskCancellation(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	counter := atomic.Int32{}

	gm.StartPeriodicTask("cancel-periodic", 50*time.Millisecond, func() {
		counter.Add(1)
	})

	time.Sleep(120 * time.Millisecond)

	gm.StopGoroutine("cancel-periodic")

	countBeforeStop := counter.Load()

	time.Sleep(120 * time.Millisecond)

	countAfterStop := counter.Load()

	// One more run may be in flight at stop.
	if countAfterStop > countBeforeStop+1 {
		t.Errorf("Expected periodic task to stop executing, before: %d, after: %d",
			countBeforeStop, countAfterStop)
	}
}

func TestStopGoroutine(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	stopped := atomic.Bool{}

	gm.StartGoroutine("stop-test", func(ctx context.Context) {
		<-ctx.Done()
		stopped.Store(true)
	})

	time.Sleep(50 * time.Millisecond)

	gm.StopGoroutine("stop-test")

	time.Sleep(50 * time.Millisecond)

	if !stopped.Load() {
		t.Error("Expected goroutine to be stopped")
	}

	status := gm.GetStatus()
	if goroutineStatus, exists := status["stop-test"]; exists {
		if goroutineStatus.Running {
			t.Error("Expected goroutine to be marked as not running")
		}
	}
}

func TestStopGoroutineNonExistent(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	gm.StopGoroutine("non-existent")
}

func TestStopGoroutineAlreadyStopped(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	gm.StartGoroutine("already-stopped", func(ctx context.Context) {
	})

	time.Sleep(50 * time.Millisecond)

	gm.StopGoroutine("already-stopped")
}

func TestShutdownGraceful(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	counter := atomic.Int32{}

	for i := 0; i < 5; i++ {
		name := "goroutine-" + string(rune('0'+i))
		gm.StartGoroutine(name, func(ctx context.Context) {
			counter.Add(1)
			<-ctx.Done()
			counter.Add(-1)
		})
	}

	time.Sleep(100 * time.Millisecond)

	if counter.Load() != 5 {
		t.Errorf("Expected 5 goroutines running, got %d", counter.Load())
	}

	err := gm.Shutdown(time.Second)

	if err != nil {
		t.Errorf("Expected graceful shutdown, got error: %v", err)
	}

	if counter.Load() != 0 {
		t.Errorf("Expected all goroutines to complete cleanup, got %d still running", counter.Load())
	}
}

func TestShutdownWithTimeout(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	gm.StartGoroutine("stubborn", func(ctx context.Context) {
		time.Sleep(500 * time.Millisecond)
	})

	time.Sleep(50 * time.Millisecond)

	err := gm.Shutdown(10 * time.Millisecond)

	if err == nil {
		t.Error("Expected timeout error")
	}

	if err != ErrShutdownTimeout {
		t.Errorf("Expected ErrShutdownTimeout, got %v", err)
	}
}

func TestShutdownEmpty(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	err := gm.Shutdown(time.Second)

	if err != nil {
		t.Errorf("Expected no error for empty shutdown, got: %v", err)
	}
}

func TestGetStatus(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	gm.StartGoroutine("running", func(ctx context.Context) {
		<-ctx.Done()
	})

	gm.StartGoroutine("quick", func(ctx context.Context) {
	})

	time.Sleep(50 * time.Millisecond)

	status := gm.GetStatus()

	// Finished goroutines are pruned, so only the live one remains.
	if len(status) != 1 {
		t.Errorf("Expected 1 live goroutine in status, got %d", len(status))
	}

	if runningStatus, exists := status["running"]; exists {
		if !runningStatus.Running {
			t.Error("Expected 'running' goroutine to be marked as running")
		}

		if runningStatus.Name != "running" {
			t.Errorf("Expected name 'running', got %s", runningStatus.Name)
		}

		if runningStatus.StartTime.IsZero() {
			t.Error("Expected non-zero start time")
		}

		if runningStatus.Runtime <= 0 {
			t.Error("Expected positive runtime")
		}
	} else {
		t.Error("Expected 'running' goroutine in status")
	}

	if _, exists := status["quick"]; exists {
		t.Error("Expected finished 'quick' goroutine to be pruned from status")
	}
}

func TestGetStatusEmpty(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	status := gm.GetStatus()

	if status == nil {
		t.Fatal("Expected non-nil status map")
	}

	if len(status) != 0 {
		t.Errorf("Expected empty status, got %d entries", len(status))
	}
}

func TestConcurrentStartGoroutine(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(2 * time.Second)

	counter := atomic.Int32{}
	const numGoroutines = 50

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			name := "concurrent-" + string(rune('0'+id%10)) + string(rune('0'+id/10))
			gm.StartGoroutine(name, func(ctx context.Context) {
				counter.Add(1)
				<-ctx.Done() // stay alive so it is still tracked
				counter.Add(-1)
			})
		}(i)
	}

	time.Sleep(150 * time.Millisecond)

	status := gm.GetStatus()
	if len(status) < numGoroutines/2 {
		t.Errorf("Expected at least %d goroutines, got %d", numGoroutines/2, len(status))
	}
}

func TestConcurrentStopGoroutine(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	const numGoroutines = 20

	for i := 0; i < numGoroutines; i++ {
		name := "stop-concurrent-" + string(rune('0'+i%10))
		gm.StartGoroutine(name, func(ctx context.Context) {
			<-ctx.Done()
		})
	}

	time.Sleep(50 * time.Millisecond)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			name := "stop-concurrent-" + string(rune('0'+id%10))
			gm.StopGoroutine(name)
		}(i)
	}

	time.Sleep(100 * time.Millisecond)

	status := gm.GetStatus()
	for _, s := range status {
		if s.Running {
			t.Errorf("Expected goroutine %s to be stopped", s.Name)
		}
	}
}

func TestConcurrentGetStatus(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	for i := 0; i < 10; i++ {
		name := "status-test-" + string(rune('0'+i))
		gm.StartGoroutine(name, func(ctx context.Context) {
			<-ctx.Done()
		})
	}

	done := make(chan struct{})
	for i := 0; i < 20; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				_ = gm.GetStatus()
			}
			done <- struct{}{}
		}()
	}

	for i := 0; i < 20; i++ {
		<-done
	}
}

func TestShutdownTimeoutError(t *testing.T) {
	err := ErrShutdownTimeout

	if err.Error() != "shutdown timeout: some goroutines did not stop in time" {
		t.Errorf("Unexpected error message: %s", err.Error())
	}
}

func TestStartGoroutineAfterShutdown(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	_ = gm.Shutdown(time.Second)

	executed := atomic.Bool{}

	gm.StartGoroutine("after-shutdown", func(ctx context.Context) {
		executed.Store(true)
		<-ctx.Done()
	})

	time.Sleep(50 * time.Millisecond)

	status := gm.GetStatus()
	if _, exists := status["after-shutdown"]; exists {
		t.Log("Goroutine was tracked even after shutdown")
	}
}

func TestMultipleShutdowns(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)

	err1 := gm.Shutdown(time.Second)
	if err1 != nil {
		t.Errorf("Expected first shutdown to succeed, got: %v", err1)
	}

	err2 := gm.Shutdown(time.Second)
	if err2 != nil {
		t.Errorf("Expected second shutdown to succeed, got: %v", err2)
	}
}

func TestGoroutineWithImmediateReturn(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	executed := atomic.Bool{}

	gm.StartGoroutine("immediate", func(ctx context.Context) {
		executed.Store(true)
	})

	time.Sleep(50 * time.Millisecond)

	if !executed.Load() {
		t.Error("Expected goroutine to execute")
	}

	status := gm.GetStatus()
	if goroutineStatus, exists := status["immediate"]; exists {
		if goroutineStatus.Running {
			t.Error("Expected immediately-returning goroutine to be marked as not running")
		}
	}
}

func TestPeriodicTaskPanicRecovery(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	gm := NewGoroutineManager(logger)
	defer gm.Shutdown(time.Second)

	counter := atomic.Int32{}

	gm.StartPeriodicTask("panic-periodic", 50*time.Millisecond, func() {
		counter.Add(1)
		if counter.Load() == 2 {
			panic("periodic panic")
		}
	})

	time.Sleep(200 * time.Millisecond)

	status := gm.GetStatus()
	if goroutineStatus, exists := status["panic-periodic"]; exists {
		if goroutineStatus.Running {
			t.Error("Expected panicked periodic task to stop")
		}
	}
}
