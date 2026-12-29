package traefikoidc

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRefreshCoordinatorRaceCondition(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	// Allow many attempts.
	config.MaxRefreshAttempts = 100
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	var executions int32
	refreshFunc := func() (*TokenResponse, error) {
		atomic.AddInt32(&executions, 1)
		time.Sleep(50 * time.Millisecond) // simulated work
		return &TokenResponse{
			AccessToken:  "test_token",
			RefreshToken: "test_refresh",
		}, nil
	}

	const numGoroutines = 50
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	ctx := context.Background()
	sessionID := "test_session"
	refreshToken := "test_refresh_token"

	startChan := make(chan struct{})

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			<-startChan

			result, err := coordinator.CoordinateRefresh(
				ctx,
				sessionID,
				refreshToken,
				refreshFunc,
			)

			if err != nil {
				t.Errorf("Goroutine %d: unexpected error: %v", id, err)
			}
			if result == nil || result.AccessToken != "test_token" {
				t.Errorf("Goroutine %d: invalid result", id)
			}
		}(i)
	}

	close(startChan)

	wg.Wait()

	actualExecutions := atomic.LoadInt32(&executions)
	t.Logf("Executions: %d out of %d goroutines", actualExecutions, numGoroutines)

	// Up to 3 executions is accepted for timing slack.
	if actualExecutions > 3 {
		t.Errorf("Too many refresh executions: %d (expected <= 3)", actualExecutions)
	}

	metrics := coordinator.GetMetrics()
	if total, ok := metrics["total_requests"].(int64); ok {
		if total != int64(numGoroutines) {
			t.Errorf("Expected %d total requests, got %d", numGoroutines, total)
		}
	}
}

func TestRefreshCoordinatorNoRaceWithDifferentTokens(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	// Room for 10 different tokens.
	config.MaxConcurrentRefreshes = 15
	config.DeduplicationCleanupDelay = 0
	// 5 goroutines per token.
	config.MaxRefreshAttempts = 10
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	const numTokens = 10
	const goroutinesPerToken = 5

	var totalExecutions int32
	var wg sync.WaitGroup
	wg.Add(numTokens * goroutinesPerToken)

	refreshFunc := func() (*TokenResponse, error) {
		atomic.AddInt32(&totalExecutions, 1)
		time.Sleep(10 * time.Millisecond)
		return &TokenResponse{
			AccessToken: "token",
		}, nil
	}

	baseID := time.Now().UnixNano()
	for tokenID := 0; tokenID < numTokens; tokenID++ {
		sessionID := fmt.Sprintf("session_%d_%d", baseID, tokenID)
		refreshToken := fmt.Sprintf("refresh_%d_%d", baseID, tokenID)

		for i := 0; i < goroutinesPerToken; i++ {
			go func(tid, gid int) {
				defer wg.Done()

				ctx := context.Background()
				_, err := coordinator.CoordinateRefresh(
					ctx,
					sessionID,
					refreshToken,
					refreshFunc,
				)

				if err != nil && err.Error() != "maximum concurrent refresh operations reached" {
					// Concurrent-limit errors are expected.
					t.Errorf("Token %d, Goroutine %d: unexpected error: %v", tid, gid, err)
				}
			}(tokenID, i)
		}
	}

	wg.Wait()

	// About one execution per token, 2 with timing slack.
	actualExecutions := atomic.LoadInt32(&totalExecutions)
	t.Logf("Total executions: %d for %d different tokens", actualExecutions, numTokens)

	if actualExecutions > numTokens*2 {
		t.Errorf("Too many executions: %d (expected ~%d)", actualExecutions, numTokens)
	}
}
