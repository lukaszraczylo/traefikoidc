package traefikoidc

import (
	"testing"
	"time"
)

// A second Shutdown must not panic: two teardown paths can call it.
func TestRefreshCoordinatorShutdownIdempotent(t *testing.T) {
	rc := NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), NewLogger(DefaultLogLevel))
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("second Shutdown panicked: %v", r)
		}
	}()
	rc.Shutdown()
	rc.Shutdown()
}

// Shutdown returns in time and the cleanup goroutine exits, observed through rc.wg.
func TestRefreshCoordinatorShutdownStopsCleanup(t *testing.T) {
	rc := NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), NewLogger(DefaultLogLevel))
	// Let cleanup start its loop.
	time.Sleep(50 * time.Millisecond)

	shutdownDone := make(chan struct{})
	go func() {
		rc.Shutdown()
		close(shutdownDone)
	}()

	select {
	case <-shutdownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not return within the deadline — the cleanup goroutine did not exit (stop signal missing?)")
	}

	// rc.wg brackets cleanupRoutine, so an immediate wait proves it exited.
	wgDone := make(chan struct{})
	go func() {
		rc.wg.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("cleanup goroutine's WaitGroup entry was not released after Shutdown returned")
	}
}
