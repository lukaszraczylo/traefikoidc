package traefikoidc

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// With a refreshFunc that never returns, Shutdown gives up after shutdownRefreshDrainTimeout and
// the waiter gets an error. A refresh that finishes within it keeps its (possibly rotated) tokens.
func TestRefreshCoordinatorShutdownReleasesWaiterOnInflight(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	cfg := DefaultRefreshCoordinatorConfig()
	cfg.RefreshTimeout = shutdownRefreshDrainTimeout + 10*time.Second // keep RefreshTimeout out of the way; only the drain cap should bound Shutdown
	rc := NewRefreshCoordinator(cfg, logger)

	started := make(chan struct{})
	release := make(chan struct{})
	waiterErrCh := make(chan error, 1)

	go func() {
		_, err := rc.CoordinateRefresh(context.Background(), "s1", "rt1", func() (*TokenResponse, error) {
			close(started)
			<-release
			return &TokenResponse{}, nil
		})
		waiterErrCh <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh never started")
	}
	defer close(release) // let the leaked refreshFunc goroutine finish

	shutDone := make(chan struct{})
	shutdownStart := time.Now()
	go func() { rc.Shutdown(); close(shutDone) }()

	select {
	case <-shutDone:
	case <-time.After(shutdownRefreshDrainTimeout + 2*time.Second):
		t.Fatal("Shutdown did not return after the shutdown drain cap elapsed")
	}
	if elapsed := time.Since(shutdownStart); elapsed < shutdownRefreshDrainTimeout {
		t.Fatalf("Shutdown returned after %v, want at least the %v drain cap since the refresh never completed on its own", elapsed, shutdownRefreshDrainTimeout)
	}

	// Shutdown's wg.Wait must not return before executeRefreshAsync records the aborted outcome.
	if got := atomic.LoadInt32(&rc.circuitBreaker.failures); got != 1 {
		t.Fatalf("Shutdown returned before the tracked refresh goroutine finished: circuit-breaker failures=%d, want 1", got)
	}

	select {
	case err := <-waiterErrCh:
		if err == nil {
			t.Fatal("waiter of an operation aborted by Shutdown must get an error, not a nil result")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("waiter did not get a result within 1s of Shutdown returning — looks like a hang")
	}
	_ = logger
}
