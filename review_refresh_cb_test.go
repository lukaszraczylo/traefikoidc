package traefikoidc

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// The circuit breaker and session counters record once per refresh operation, not once per waiter.
func TestRefreshCoordinator_SingleCircuitBreakerRecordPerOperation(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.MaxRefreshAttempts = 1000 // keep cooldown out of the way
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	const waiters = 4 // at least MaxFailures (3)

	// one shared failing operation
	var upstreamCalls int32
	failingRefresh := func() (*TokenResponse, error) {
		atomic.AddInt32(&upstreamCalls, 1)
		return nil, errors.New("provider_down")
	}

	sameToken := "shared_rotating_token"
	sameSession := "shared_session"

	var wg sync.WaitGroup
	wg.Add(waiters)
	var gotErrs int32
	for range waiters {
		go func() {
			defer wg.Done()
			_, err := coordinator.CoordinateRefresh(context.Background(), sameSession, sameToken, failingRefresh)
			if err != nil {
				atomic.AddInt32(&gotErrs, 1)
			}
		}()
	}
	wg.Wait()

	if atomic.LoadInt32(&gotErrs) != waiters {
		t.Fatalf("all waiters should observe the failure, got %d/%d errors", gotErrs, waiters)
	}
	if atomic.LoadInt32(&upstreamCalls) != 1 {
		t.Fatalf("one shared operation must make exactly one upstream call, got %d", upstreamCalls)
	}

	// One upstream failure leaves the breaker closed.
	success := func() (*TokenResponse, error) {
		return &TokenResponse{
			AccessToken:  "new_access_token",
			RefreshToken: "new_refresh_token",
			IDToken:      "new_id_token",
			ExpiresIn:    3600,
		}, nil
	}

	resp, err := coordinator.CoordinateRefresh(context.Background(), "other_session", "other_token", success)
	if err != nil {
		t.Fatalf("follow-up refresh must be allowed while the circuit breaker is closed (got %v): %v",
			coordinator.circuitBreaker.GetState(), err)
	}
	if resp == nil || resp.AccessToken != "new_access_token" {
		t.Fatalf("expected successful follow-up refresh, got %+v", resp)
	}
}

// Distinct failing operations still open the breaker.
func TestRefreshCoordinator_SuccessOnlyAfterCombinedOperations(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.MaxRefreshAttempts = 1000
	// Zero delay removes the in-flight entry with no timer, right after done closes.
	config.DeduplicationCleanupDelay = 0
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	failingRefresh := func() (*TokenResponse, error) {
		return nil, errors.New("provider_down")
	}

	// MaxFailures=3: three distinct operations open it. Polling for entry removal makes each
	// attempt new.
	for range 3 {
		_, err := coordinator.CoordinateRefresh(
			context.Background(),
			"target_session",
			"target_token", // same token, three sequential operations
			failingRefresh,
		)
		if err == nil {
			t.Fatal("expected refresh to fail")
		}
		waitForRefreshDrain(t, coordinator, "target_token")
	}

	if got := coordinator.circuitBreaker.GetState(); got != "open" {
		t.Fatalf("three real failures should open the circuit breaker, got state %q", got)
	}
}
