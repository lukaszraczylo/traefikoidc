package traefikoidc

import (
	"context"
	"testing"
	"time"
)

// Close() must re-check "last live instance" under lock when it stops process-global singletons: a
// new instance from an overlapping reload can register and adopt them during teardown. The test
// drives the real Close() through that window with closeTestHook, from a zeroed liveInstanceCount
// (an instance left by another test would hide a regression).
func TestFix35_ConcurrentNewKeepsSingletonAliveAcrossOldClose(t *testing.T) {
	// Restore whether memory-monitor ran before. Registered first, so it runs last, after
	// ResetGlobalMemoryMonitor.
	wasMemoryMonitorRunning := GetResourceManager().IsTaskRunning("memory-monitor")
	t.Cleanup(func() {
		if wasMemoryMonitorRunning {
			GetGlobalMemoryMonitor().StartMonitoring(context.Background(), time.Second)
		}
	})

	ResetGlobalMemoryMonitor()
	t.Cleanup(ResetGlobalMemoryMonitor)
	t.Cleanup(func() { closeTestHook = nil })

	baseline := resetLiveInstanceCountForTest()
	t.Cleanup(func() { restoreLiveInstanceCountForTest(baseline) })

	// Old instance: live and using memory-monitor.
	registerLiveInstance()
	mm := GetGlobalMemoryMonitor()
	oldCtx, oldCancel := context.WithCancel(context.Background())
	defer oldCancel()
	mm.StartMonitoring(oldCtx, time.Second)
	if !GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("precondition: memory-monitor must be running after StartMonitoring")
	}

	// A concurrent New() registers and adopts memory-monitor between the old instance's
	// unregisterLiveInstance() and its singleton stops.
	newCtx, newCancel := context.WithCancel(context.Background())
	defer newCancel()
	closeTestHook = func() {
		registerLiveInstance()
		mm.StartMonitoring(newCtx, time.Second) // adopts: already running, so this is a no-op start.
	}
	// Undo the hook's registration and stop the task, even on early failure.
	t.Cleanup(func() {
		unregisterLiveInstance()
		_ = GetResourceManager().StopBackgroundTask("memory-monitor")
	})

	// Drive the real Close(). Every other field it touches is nil-guarded.
	oldInstance := &TraefikOidc{logger: GetSingletonNoOpLogger()}
	if err := oldInstance.Close(); err != nil {
		t.Fatalf("Close returned an error: %v", err)
	}

	if !GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("memory-monitor must keep running: a new instance registered and adopted it before Close's last-instance decision")
	}
}

// stopIfLastInstance holds liveInstanceMu across both the check and the stop, so a concurrent
// registerLiveInstance() cannot slip in while stop blocks (up to 5s per task).
func TestFix35_StopIfLastInstanceHoldsLockAcrossCheckAndStop(t *testing.T) {
	baseline := resetLiveInstanceCountForTest()
	t.Cleanup(func() { restoreLiveInstanceCountForTest(baseline) })

	stopStarted := make(chan struct{})
	releaseStop := make(chan struct{})
	stopDone := make(chan struct{})

	go func() {
		stopIfLastInstance(func() {
			close(stopStarted)
			<-releaseStop // hold the "stop" open, simulating BackgroundTask.Stop's wait.
		})
		close(stopDone)
	}()

	select {
	case <-stopStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stopIfLastInstance never invoked its stop callback at baseline (count 0)")
	}

	registerDone := make(chan struct{})
	go func() {
		registerLiveInstance()
		close(registerDone)
	}()

	select {
	case <-registerDone:
		t.Fatal("registerLiveInstance completed while the stop callback was still running — liveInstanceMu was not held across the stop, reopening the check-then-stop window")
	case <-time.After(100 * time.Millisecond):
		// Expected: still blocked.
	}

	close(releaseStop)

	select {
	case <-registerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("registerLiveInstance did not complete after the stop callback released liveInstanceMu")
	}
	<-stopDone

	unregisterLiveInstance() // balance the registerLiveInstance above
}

// resetLiveInstanceCountForTest zeroes liveInstanceCount and returns the old value to restore.
func resetLiveInstanceCountForTest() int32 {
	liveInstanceMu.Lock()
	defer liveInstanceMu.Unlock()
	previous := liveInstanceCount
	liveInstanceCount = 0
	return previous
}

// restoreLiveInstanceCountForTest restores it.
func restoreLiveInstanceCountForTest(previous int32) {
	liveInstanceMu.Lock()
	defer liveInstanceMu.Unlock()
	liveInstanceCount = previous
}
