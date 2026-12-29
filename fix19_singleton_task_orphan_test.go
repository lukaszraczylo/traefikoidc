package traefikoidc

import (
	"sync/atomic"
	"testing"
	"time"
)

// A second RegisterBackgroundTask must not replace a registered, not yet started task:
// CreateSingletonTask does not hold tasksMu across register, check and start, so the replaced task
// would be started by the first caller and run forever, unreachable by StopAllTasks. The test
// replays that interleaving without goroutines.
func TestFix19_RegisterBackgroundTaskKeepsPendingTaskNoOrphan(t *testing.T) {
	rm := GetResourceManager()
	name := "fix19-" + t.Name()

	var count1, count2 int32

	// Caller A registers T1.
	if err := rm.RegisterBackgroundTask(name, 5*time.Millisecond, func() {
		atomic.AddInt32(&count1, 1)
	}); err != nil {
		t.Fatalf("first RegisterBackgroundTask: %v", err)
	}

	// A reads its handle but has not started it.
	rm.tasksMu.RLock()
	aTask := rm.tasks[name]
	rm.tasksMu.RUnlock()
	if aTask == nil {
		t.Fatal("task not present in registry after first RegisterBackgroundTask")
	}

	// B registers the same name before A calls Start().
	if err := rm.RegisterBackgroundTask(name, 5*time.Millisecond, func() {
		atomic.AddInt32(&count2, 1)
	}); err != nil {
		t.Fatalf("second RegisterBackgroundTask: %v", err)
	}

	// A starts the handle it read.
	aTask.Start()

	if err := rm.StartBackgroundTask(name); err != nil {
		t.Fatalf("StartBackgroundTask: %v", err)
	}

	time.Sleep(60 * time.Millisecond)

	// Stop only this test's task: StopAllTasks would stop unrelated process-global singletons.
	if err := rm.StopBackgroundTask(name); err != nil {
		t.Fatalf("StopBackgroundTask(%q): %v", name, err)
	}

	// count1 must not move after the stop.
	afterStop1 := atomic.LoadInt32(&count1)
	time.Sleep(60 * time.Millisecond)
	final1 := atomic.LoadInt32(&count1)

	if final1 != afterStop1 {
		t.Fatalf("task wrapping count1 kept running after StopBackgroundTask (orphan escaped registry): %d -> %d", afterStop1, final1)
	}
	if afterStop1 == 0 {
		t.Fatal("precondition: task wrapping count1 never ran at all")
	}

	// count2 must never run.
	if got := atomic.LoadInt32(&count2); got != 0 {
		t.Fatalf("second RegisterBackgroundTask call must not create and start a second task while the first is still pending; count2=%d", got)
	}

	// Stop the task even if an assertion failed.
	aTask.Stop()
	rm.tasksMu.RLock()
	bTask := rm.tasks[name]
	rm.tasksMu.RUnlock()
	if bTask != nil {
		bTask.Stop()
	}
}
