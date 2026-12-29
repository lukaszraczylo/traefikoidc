package traefikoidc

import (
	"testing"
	"time"
)

// Close() must not stop the shared health-check task out from under a GracefulDegradation created
// between its last-instance decision and the stop: that instance would adopt the task and lose it.
// The test pauses Close() at beforeSharedTaskStop, creates an instance, then lets the stop run.
func TestSharedHealthTaskSurvivesCreateDuringLastClose(t *testing.T) {
	t.Cleanup(snapshotAndClearGdInstancesForTest())

	cfg := DefaultGracefulDegradationConfig()
	cfg.HealthCheckInterval = time.Hour
	logger := GetSingletonNoOpLogger()

	gdA := NewGracefulDegradation(cfg, logger)
	waitForHealthRoutineSettled(t, gdA)
	if !GetResourceManager().IsTaskRunning(gdHealthTaskName) {
		t.Fatal("precondition: shared health-check task must run while gdA is live")
	}

	parked := make(chan struct{})
	release := make(chan struct{})
	gdA.beforeSharedTaskStop = func() {
		close(parked)
		<-release
	}

	closed := make(chan struct{})
	go func() {
		gdA.Close()
		close(closed)
	}()
	select {
	case <-parked:
	case <-time.After(5 * time.Second):
		t.Fatal("gdA.Close did not reach the shared-task stop")
	}

	created := make(chan *GracefulDegradation, 1)
	go func() { created <- NewGracefulDegradation(cfg, logger) }()

	// A serialized gdB waits behind gdA's stop; the timeout only bounds the wait.
	var gdB *GracefulDegradation
	select {
	case gdB = <-created:
		waitForHealthRoutineSettled(t, gdB)
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("gdA.Close did not return")
	}
	if gdB == nil {
		select {
		case gdB = <-created:
		case <-time.After(10 * time.Second):
			t.Fatal("NewGracefulDegradation did not return after gdA.Close")
		}
	}
	defer gdB.Close()
	waitForHealthRoutineSettled(t, gdB)

	if !GetResourceManager().IsTaskRunning(gdHealthTaskName) {
		t.Fatal("shared health-check task is stopped although gdB is still live")
	}
}
