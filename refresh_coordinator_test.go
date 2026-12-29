package traefikoidc

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// waitForRefreshDrain polls until refreshToken leaves the in-flight map. A fixed sleep races:
// performCleanup runs after close(operation.done), so a released waiter can still see the entry
// and join the finished operation.
func waitForRefreshDrain(t *testing.T, rc *RefreshCoordinator, refreshToken string) {
	t.Helper()
	tokenHash := rc.hashRefreshToken(refreshToken)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := rc.inFlightRefreshes.Load(tokenHash); !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("refresh operation for token %q never drained from the in-flight map", refreshToken)
		}
		time.Sleep(time.Millisecond)
	}
}

// Concurrent refreshes of one token run a single operation.
func TestConcurrentRefreshDeduplication(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	// Default cleanup delay: this tests deduplication, so rate limiting must not interfere.
	config.MaxRefreshAttempts = 1000
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	var refreshExecutions int32

	refreshFunc := func() (*TokenResponse, error) {
		atomic.AddInt32(&refreshExecutions, 1)
		// Simulated processing time.
		time.Sleep(100 * time.Millisecond)
		return &TokenResponse{
			AccessToken:  "new_access_token",
			RefreshToken: "new_refresh_token",
			IDToken:      "new_id_token",
			ExpiresIn:    3600,
		}, nil
	}

	numRequests := 100
	var wg sync.WaitGroup
	wg.Add(numRequests)

	results := make(chan *TokenResponse, numRequests)
	errors := make(chan error, numRequests)

	refreshToken := fmt.Sprintf("test_refresh_token_%d", time.Now().UnixNano())
	sessionID := fmt.Sprintf("test_session_%d", time.Now().UnixNano())

	for i := 0; i < numRequests; i++ {
		go func(reqID int) {
			defer wg.Done()

			ctx := context.Background()
			resp, err := coordinator.CoordinateRefresh(
				ctx,
				sessionID,
				refreshToken,
				refreshFunc,
			)

			if err != nil {
				errors <- err
			} else {
				results <- resp
			}
		}(i)
	}

	wg.Wait()
	close(results)
	close(errors)

	actualExecutions := atomic.LoadInt32(&refreshExecutions)
	// Up to 2 executions is accepted: a late goroutine can start as the first completes.
	if actualExecutions > 2 {
		t.Errorf("Expected 1-2 refresh executions, got %d", actualExecutions)
	}

	var firstResponse *TokenResponse
	responseCount := 0

	for resp := range results {
		responseCount++
		if firstResponse == nil {
			firstResponse = resp
		} else {
			// All responses are identical.
			if resp.AccessToken != firstResponse.AccessToken {
				t.Error("Different responses returned for concurrent requests")
			}
		}
	}

	errorCount := 0
	for range errors {
		errorCount++
	}

	if errorCount > 0 {
		t.Errorf("Unexpected errors in concurrent requests: %d", errorCount)
	}

	if responseCount != numRequests {
		t.Errorf("Expected %d successful responses, got %d", numRequests, responseCount)
	}

	metrics := coordinator.GetMetrics()
	if deduped, ok := metrics["deduplicated_requests"].(int64); ok {
		// At least 98 of 100 must be deduplicated.
		if deduped < int64(numRequests-2) {
			t.Errorf("Expected at least %d deduplicated requests, got %d", numRequests-2, deduped)
		}
	}
}

// Refresh attempts are rate limited per session.
func TestRefreshRateLimiting(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.MaxRefreshAttempts = 3
	config.RefreshAttemptWindow = 1 * time.Second
	config.RefreshCooldownPeriod = 2 * time.Second
	// DeduplicationCleanupDelay=0 removes the in-flight entry with no timer.
	config.DeduplicationCleanupDelay = 0

	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	// Keep the circuit breaker out of the rate limit test.
	coordinator.circuitBreaker.config.MaxFailures = 10

	sessionID := "rate_limited_session"
	refreshToken := "test_refresh_token"

	refreshFunc := func() (*TokenResponse, error) {
		return nil, fmt.Errorf("refresh failed")
	}

	var attempts int
	var cooldownTriggered bool

	for i := 0; i < 5; i++ {
		ctx := context.Background()
		_, err := coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)

		if err != nil {
			if err.Error() == "refresh attempts exceeded for session, in cooldown period" {
				cooldownTriggered = true
				break
			}
		}
		attempts++
		// Wait for the entry to leave the in-flight map.
		waitForRefreshDrain(t, coordinator, refreshToken)
	}

	// applyLeaderGates checks cooldown before recording the attempt, so N attempts run and attempt
	// N+1 is denied.
	expectedSuccessfulAttempts := config.MaxRefreshAttempts
	if attempts != expectedSuccessfulAttempts {
		t.Errorf("Expected %d successful attempts before cooldown, got %d", expectedSuccessfulAttempts, attempts)
	}

	if !cooldownTriggered {
		t.Error("Cooldown was not triggered after max attempts")
	}

	ctx := context.Background()
	_, err := coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)
	if err == nil || err.Error() != "refresh attempts exceeded for session, in cooldown period" {
		t.Error("Request should be blocked during cooldown period")
	}

	// Wait for the cooldown to expire.
	time.Sleep(config.RefreshCooldownPeriod + 100*time.Millisecond)

	_, err = coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)
	if err != nil && err.Error() == "refresh attempts exceeded for session, in cooldown period" {
		t.Error("Request should be allowed after cooldown period")
	}
}

// The circuit breaker stops repeated refresh failures.
func TestCircuitBreakerProtection(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	// DeduplicationCleanupDelay=0 removes the in-flight entry with no timer.
	config.DeduplicationCleanupDelay = 0
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	// Trip after 3 failures.
	coordinator.circuitBreaker.config.MaxFailures = 3
	coordinator.circuitBreaker.config.OpenDuration = 1 * time.Second

	refreshFunc := func() (*TokenResponse, error) {
		return nil, fmt.Errorf("service unavailable")
	}

	// Distinct failing operations: the drain wait below keeps a call from joining the previous
	// one.
	var tripCount int
	for i := 0; i < 5; i++ {
		ctx := context.Background()
		_, err := coordinator.CoordinateRefresh(
			ctx,
			fmt.Sprintf("session_%d", i), // Different sessions
			"refresh_token",
			refreshFunc,
		)
		waitForRefreshDrain(t, coordinator, "refresh_token")

		if err != nil && err.Error() == "refresh circuit breaker is open due to repeated failures" {
			tripCount++
		}
	}

	if tripCount == 0 {
		t.Error("Circuit breaker did not trip after repeated failures")
	}

	if coordinator.circuitBreaker.GetState() != "open" {
		t.Errorf("Expected circuit breaker state 'open', got '%s'", coordinator.circuitBreaker.GetState())
	}

	// Wait for half-open.
	time.Sleep(coordinator.circuitBreaker.config.OpenDuration + 100*time.Millisecond)

	successfulRefreshFunc := func() (*TokenResponse, error) {
		return &TokenResponse{
			AccessToken: "new_token",
		}, nil
	}

	ctx := context.Background()
	_, err := coordinator.CoordinateRefresh(ctx, "session_recovery", "refresh_token", successfulRefreshFunc)
	if err != nil {
		t.Errorf("Circuit breaker should allow request in half-open state: %v", err)
	}

	if coordinator.circuitBreaker.GetState() != "closed" {
		t.Errorf("Expected circuit breaker state 'closed' after successful request, got '%s'",
			coordinator.circuitBreaker.GetState())
	}
}

// Sustained concurrent refreshes must not leak memory.
func TestMemoryLeakPrevention(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping memory leak test in short mode")
	}

	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.CleanupInterval = 100 * time.Millisecond
	config.DeduplicationCleanupDelay = 0 // Immediate cleanup for deterministic test behavior
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	runtime.GC()
	runtime.GC()
	var initialMem runtime.MemStats
	runtime.ReadMemStats(&initialMem)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	numWorkers := 10
	wg.Add(numWorkers)

	for i := 0; i < numWorkers; i++ {
		go func(workerID int) {
			defer wg.Done()

			refreshCount := 0
			refreshFunc := func() (*TokenResponse, error) {
				// Varying response times.
				time.Sleep(time.Duration(workerID*10) * time.Millisecond)
				return &TokenResponse{
					AccessToken:  fmt.Sprintf("token_%d_%d", workerID, refreshCount),
					RefreshToken: fmt.Sprintf("refresh_%d_%d", workerID, refreshCount),
				}, nil
			}

			for {
				select {
				case <-ctx.Done():
					return
				default:
					sessionID := fmt.Sprintf("session_%d", workerID)
					refreshToken := fmt.Sprintf("refresh_%d_%d", workerID, refreshCount)

					_, _ = coordinator.CoordinateRefresh(
						context.Background(),
						sessionID,
						refreshToken,
						refreshFunc,
					)

					refreshCount++
					time.Sleep(10 * time.Millisecond)
				}
			}
		}(i)
	}

	wg.Wait()

	time.Sleep(2 * config.CleanupInterval)

	runtime.GC()
	runtime.GC()
	var finalMem runtime.MemStats
	runtime.ReadMemStats(&finalMem)

	var memGrowthMB float64
	if finalMem.HeapAlloc >= initialMem.HeapAlloc {
		memGrowthMB = float64(finalMem.HeapAlloc-initialMem.HeapAlloc) / (1024 * 1024)
	} else {
		memGrowthMB = 0
	}

	t.Logf("Initial memory: %.2f MB", float64(initialMem.HeapAlloc)/(1024*1024))
	t.Logf("Final memory: %.2f MB", float64(finalMem.HeapAlloc)/(1024*1024))
	t.Logf("Memory growth: %.2f MB", memGrowthMB)

	if memGrowthMB > 50 {
		t.Errorf("Excessive memory growth detected: %.2f MB", memGrowthMB)
	}

	metrics := coordinator.GetMetrics()
	if inflight, ok := metrics["current_inflight"].(int32); ok {
		if inflight != 0 {
			t.Errorf("Expected 0 in-flight operations after completion, got %d", inflight)
		}
	}

	// sync.Map has no Len, so count with Range.
	sessionCount := 0
	coordinator.sessionRefreshAttempts.Range(func(_, _ interface{}) bool {
		sessionCount++
		return true
	})

	// Only recent sessions remain.
	if sessionCount > numWorkers*2 {
		t.Errorf("Session cleanup not working properly, %d sessions remain", sessionCount)
	}
}

// Refresh operations time out.
func TestRefreshTimeoutHandling(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.RefreshTimeout = 100 * time.Millisecond
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	refreshFunc := func() (*TokenResponse, error) {
		time.Sleep(1 * time.Second) // Much longer than timeout
		return &TokenResponse{AccessToken: "token"}, nil
	}

	ctx := context.Background()
	start := time.Now()

	_, err := coordinator.CoordinateRefresh(ctx, "session", "refresh_token", refreshFunc)

	elapsed := time.Since(start)

	if err == nil {
		t.Error("Expected timeout error, got nil")
	}

	if elapsed > 200*time.Millisecond {
		t.Errorf("Timeout took too long: %v", elapsed)
	}

	if err != nil && err.Error() != fmt.Sprintf("refresh operation timed out after %v", config.RefreshTimeout) {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestConcurrentDifferentTokens(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	numTokens := 10
	var wg sync.WaitGroup
	wg.Add(numTokens)

	executionOrder := make([]int, 0, numTokens)
	var executionMutex sync.Mutex

	for i := 0; i < numTokens; i++ {
		go func(tokenID int) {
			defer wg.Done()

			refreshFunc := func() (*TokenResponse, error) {
				executionMutex.Lock()
				executionOrder = append(executionOrder, tokenID)
				executionMutex.Unlock()

				// Varying processing times.
				time.Sleep(time.Duration(tokenID*10) * time.Millisecond)

				return &TokenResponse{
					AccessToken:  fmt.Sprintf("token_%d", tokenID),
					RefreshToken: fmt.Sprintf("refresh_%d", tokenID),
				}, nil
			}

			ctx := context.Background()
			resp, err := coordinator.CoordinateRefresh(
				ctx,
				fmt.Sprintf("session_%d", tokenID),
				fmt.Sprintf("refresh_token_%d", tokenID),
				refreshFunc,
			)

			if err != nil {
				t.Errorf("Token %d refresh failed: %v", tokenID, err)
			}

			if resp == nil || resp.AccessToken != fmt.Sprintf("token_%d", tokenID) {
				t.Errorf("Token %d got wrong response", tokenID)
			}
		}(i)
	}

	wg.Wait()

	if len(executionOrder) != numTokens {
		t.Errorf("Expected %d executions, got %d", numTokens, len(executionOrder))
	}

	// Different tokens are not deduplicated.
	metrics := coordinator.GetMetrics()
	if deduped, ok := metrics["deduplicated_requests"].(int64); ok {
		if deduped != 0 {
			t.Errorf("No deduplication expected for different tokens, got %d", deduped)
		}
	}
}

func TestMaxConcurrentRefreshes(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.MaxConcurrentRefreshes = 2
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	var currentConcurrent int32
	var maxConcurrent int32

	refreshFunc := func() (*TokenResponse, error) {
		current := atomic.AddInt32(&currentConcurrent, 1)

		for {
			max := atomic.LoadInt32(&maxConcurrent)
			if current <= max || atomic.CompareAndSwapInt32(&maxConcurrent, max, current) {
				break
			}
		}

		time.Sleep(100 * time.Millisecond)
		atomic.AddInt32(&currentConcurrent, -1)

		return &TokenResponse{AccessToken: "token"}, nil
	}

	numRequests := 10
	var wg sync.WaitGroup
	wg.Add(numRequests)

	errors := make([]error, 0, numRequests)
	var errorMutex sync.Mutex

	for i := 0; i < numRequests; i++ {
		go func(id int) {
			defer wg.Done()

			ctx := context.Background()
			_, err := coordinator.CoordinateRefresh(
				ctx,
				fmt.Sprintf("session_%d", id),
				fmt.Sprintf("token_%d", id),
				refreshFunc,
			)

			if err != nil {
				errorMutex.Lock()
				errors = append(errors, err)
				errorMutex.Unlock()
			}
		}(i)
	}

	wg.Wait()

	// Some requests must be rejected by the concurrency limit.
	if len(errors) == 0 {
		t.Error("Expected some requests to be rejected due to concurrency limit")
	}

	if maxConcurrent > int32(config.MaxConcurrentRefreshes) {
		t.Errorf("Max concurrent refreshes (%d) exceeded limit (%d)",
			maxConcurrent, config.MaxConcurrentRefreshes)
	}
}

// Attempt windows reset.
func TestSessionWindowReset(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.MaxRefreshAttempts = 2
	config.RefreshAttemptWindow = 500 * time.Millisecond
	config.RefreshCooldownPeriod = 2 * time.Second // cooldown longer than the window
	config.DeduplicationCleanupDelay = 0           // Immediate cleanup for deterministic test behavior

	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	// Keep the circuit breaker out of the rate limit test.
	coordinator.circuitBreaker.config.MaxFailures = 10

	// Unique identifiers avoid interference.
	sessionID := fmt.Sprintf("window_test_session_%d", time.Now().UnixNano())
	refreshToken := fmt.Sprintf("test_refresh_token_%d", time.Now().UnixNano())

	refreshFunc := func() (*TokenResponse, error) {
		return nil, fmt.Errorf("refresh failed")
	}

	for i := 0; i < config.MaxRefreshAttempts; i++ {
		ctx := context.Background()
		_, _ = coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)
		// So attempts register separately.
		time.Sleep(10 * time.Millisecond)
	}

	ctx := context.Background()
	_, err := coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)
	if err == nil || err.Error() != "refresh attempts exceeded for session, in cooldown period" {
		t.Errorf("Expected cooldown after max attempts, got: %v", err)
	}

	// Wait for the window, not the cooldown, with CI slack.
	time.Sleep(config.RefreshAttemptWindow + 200*time.Millisecond)

	// Still in cooldown: cooldown 2s is longer than the 500ms window.
	_, err = coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)
	if err == nil || err.Error() != "refresh attempts exceeded for session, in cooldown period" {
		t.Errorf("Should still be in cooldown period after window expiry, got: %v", err)
	}
}

// BenchmarkConcurrentRefreshDeduplication measures performance of deduplication
func BenchmarkConcurrentRefreshDeduplication(b *testing.B) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	refreshFunc := func() (*TokenResponse, error) {
		time.Sleep(10 * time.Millisecond)
		return &TokenResponse{
			AccessToken: "token",
		}, nil
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			ctx := context.Background()
			sessionID := fmt.Sprintf("session_%d", i%10)
			refreshToken := fmt.Sprintf("token_%d", i%10)
			_, _ = coordinator.CoordinateRefresh(ctx, sessionID, refreshToken, refreshFunc)
			i++
		}
	})

	b.StopTimer()

	metrics := coordinator.GetMetrics()
	b.Logf("Total requests: %v", metrics["total_requests"])
	b.Logf("Deduplicated: %v", metrics["deduplicated_requests"])
}

func TestCleanupRoutine(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.CleanupInterval = 100 * time.Millisecond
	config.RefreshAttemptWindow = 200 * time.Millisecond

	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	for i := 0; i < 5; i++ {
		coordinator.recordRefreshAttempt(fmt.Sprintf("session_%d", i))
	}

	countSessions := func() int {
		n := 0
		coordinator.sessionRefreshAttempts.Range(func(_, _ interface{}) bool {
			n++
			return true
		})
		return n
	}

	if initialCount := countSessions(); initialCount != 5 {
		t.Errorf("Expected 5 sessions, got %d", initialCount)
	}

	// 2x window plus cleanup interval.
	time.Sleep(2*config.RefreshAttemptWindow + 2*config.CleanupInterval)

	if finalCount := countSessions(); finalCount != 0 {
		t.Errorf("Expected 0 sessions after cleanup, got %d", finalCount)
	}
}

// Delayed cleanup must use timers, not a sleeping goroutine per refresh.
func TestNoGoroutineExplosionWithTimers(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	config := DefaultRefreshCoordinatorConfig()
	config.DeduplicationCleanupDelay = 100 * time.Millisecond // Non-zero delay
	config.MaxConcurrentRefreshes = 100                       // Allow many concurrent
	config.MaxRefreshAttempts = 10000                         // Don't rate limit

	coordinator := NewRefreshCoordinator(config, logger)
	defer coordinator.Shutdown()

	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	initialGoroutines := runtime.NumGoroutine()
	t.Logf("Initial goroutines: %d", initialGoroutines)

	const numRefreshes = 500
	var wg sync.WaitGroup
	wg.Add(numRefreshes)

	refreshFunc := func() (*TokenResponse, error) {
		return &TokenResponse{AccessToken: "token"}, nil
	}

	for i := 0; i < numRefreshes; i++ {
		go func(id int) {
			defer wg.Done()
			ctx := context.Background()
			_, _ = coordinator.CoordinateRefresh(
				ctx,
				fmt.Sprintf("session_%d", id),
				fmt.Sprintf("token_%d", id),
				refreshFunc,
			)
		}(i)
	}

	wg.Wait()

	// Timers create no goroutines, unlike a sleeper per refresh (about 500 here).
	currentGoroutines := runtime.NumGoroutine()
	t.Logf("Goroutines after %d refresh operations: %d", numRefreshes, currentGoroutines)

	goroutineIncrease := currentGoroutines - initialGoroutines

	maxAcceptableIncrease := 100 // Very generous limit

	if goroutineIncrease > maxAcceptableIncrease {
		t.Errorf("Goroutine explosion detected: started with %d, now have %d (increase of %d)",
			initialGoroutines, currentGoroutines, goroutineIncrease)
	}

	// Wait for timers and cleanup.
	time.Sleep(config.DeduplicationCleanupDelay + 50*time.Millisecond)

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	finalGoroutines := runtime.NumGoroutine()
	t.Logf("Final goroutines: %d", finalGoroutines)

	finalIncrease := finalGoroutines - initialGoroutines
	if finalIncrease > 20 {
		t.Errorf("Goroutine leak detected: started with %d, ended with %d (increase of %d)",
			initialGoroutines, finalGoroutines, finalIncrease)
	}
}

// CoordinateRefresh after Shutdown must be rejected, not run.
func TestFix36_CoordinateRefreshRejectedAfterShutdown(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	coordinator := NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), logger)
	coordinator.Shutdown()

	var ran int32
	_, err := coordinator.CoordinateRefresh(context.Background(), "fix36-session", "fix36-token", func() (*TokenResponse, error) {
		atomic.StoreInt32(&ran, 1)
		return &TokenResponse{AccessToken: "should-not-run"}, nil
	})

	if err == nil {
		t.Fatal("CoordinateRefresh called after Shutdown must return an error instead of running a new refresh")
	}
	if atomic.LoadInt32(&ran) == 1 {
		t.Fatal("refreshFunc must not run for a CoordinateRefresh call rejected after Shutdown")
	}
}

// A refresh already sent to the IdP may finish and reach its waiters: Shutdown waits up to
// shutdownRefreshDrainTimeout. Discarding a completed refresh loses a rotated one-time-use refresh
// token and forces a re-login. refreshFunc is released inside the cap via t.Cleanup.
func TestFix36_ShutdownDeliversResultForRefreshCompletingWithinDrainCap(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	cfg := DefaultRefreshCoordinatorConfig()
	cfg.RefreshTimeout = 30 * time.Second
	rc := NewRefreshCoordinator(cfg, logger)

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)

	type result struct {
		resp *TokenResponse
		err  error
	}
	waiterCh := make(chan result, 1)
	go func() {
		resp, err := rc.CoordinateRefresh(context.Background(), "fix36-cap-session", "fix36-cap-token",
			func() (*TokenResponse, error) {
				close(started)
				<-release
				return &TokenResponse{AccessToken: "delivered-within-cap"}, nil
			})
		waiterCh <- result{resp, err}
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh never started")
	}

	shutdownDone := make(chan struct{})
	go func() {
		rc.Shutdown()
		close(shutdownDone)
	}()

	// Release only after stopChan is closed, or the refresh could finish before Shutdown starts
	// and the test would pass on cancel-immediately code.
	select {
	case <-rc.stopChan:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown never closed stopChan")
	}
	releaseFn()

	select {
	case <-shutdownDone:
	case <-time.After(shutdownRefreshDrainTimeout):
		t.Fatal("Shutdown did not return after the in-flight refresh completed")
	}

	select {
	case res := <-waiterCh:
		if res.err != nil {
			t.Fatalf("waiter of a refresh that completed within the drain cap must get its tokens, got error: %v", res.err)
		}
		if res.resp == nil || res.resp.AccessToken != "delivered-within-cap" {
			t.Fatalf("waiter got unexpected result: %+v", res.resp)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("waiter did not get a result after Shutdown returned")
	}
}

// A refresh still running after shutdownRefreshDrainTimeout is abandoned and its waiter gets the
// shutdown error. refreshFunc is released via t.Cleanup.
func TestFix36_ShutdownReturnsNearCapWhenRefreshExceedsIt(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	cfg := DefaultRefreshCoordinatorConfig()
	cfg.RefreshTimeout = shutdownRefreshDrainTimeout + 30*time.Second // keep RefreshTimeout out of the way; only the drain cap should bound Shutdown
	rc := NewRefreshCoordinator(cfg, logger)

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	waiterErrCh := make(chan error, 1)
	go func() {
		_, err := rc.CoordinateRefresh(context.Background(), "fix36-exceeds-cap-session", "fix36-exceeds-cap-token",
			func() (*TokenResponse, error) {
				close(started)
				<-release
				return &TokenResponse{AccessToken: "too-late"}, nil
			})
		waiterErrCh <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh never started")
	}

	shutdownStart := time.Now()
	rc.Shutdown()
	elapsed := time.Since(shutdownStart)

	if elapsed < shutdownRefreshDrainTimeout {
		t.Fatalf("Shutdown returned after %v, want at least the %v drain cap", elapsed, shutdownRefreshDrainTimeout)
	}
	if margin := elapsed - shutdownRefreshDrainTimeout; margin > 2*time.Second {
		t.Fatalf("Shutdown took %v past the %v drain cap, want it to return near the cap", margin, shutdownRefreshDrainTimeout)
	}

	select {
	case err := <-waiterErrCh:
		if err == nil {
			t.Fatal("waiter of a refresh that outlives the shutdown drain cap must get an error")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("waiter did not get a result within 1s of Shutdown returning")
	}
}

// CoordinateRefresh during Shutdown's drain wait is rejected at once, before wg.Add.
func TestFix36_CoordinateRefreshRejectedAfterShutdownStillImmediate(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	cfg := DefaultRefreshCoordinatorConfig()
	cfg.RefreshTimeout = shutdownRefreshDrainTimeout + 30*time.Second
	rc := NewRefreshCoordinator(cfg, logger)

	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	go func() {
		_, _ = rc.CoordinateRefresh(context.Background(), "fix36-parallel-session", "fix36-parallel-token",
			func() (*TokenResponse, error) {
				close(started)
				<-release
				return &TokenResponse{}, nil
			})
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh never started")
	}

	go rc.Shutdown()
	// Wait for stopChan to close, or the call below could run before Shutdown starts and be
	// accepted.
	select {
	case <-rc.stopChan:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown never closed stopChan")
	}

	rejectStart := time.Now()
	var ran int32
	_, err := rc.CoordinateRefresh(context.Background(), "fix36-rejected-session", "fix36-rejected-token",
		func() (*TokenResponse, error) {
			atomic.StoreInt32(&ran, 1)
			return &TokenResponse{AccessToken: "should-not-run"}, nil
		})
	if elapsed := time.Since(rejectStart); elapsed > time.Second {
		t.Fatalf("CoordinateRefresh took %v to reject after Shutdown started, want near-immediate", elapsed)
	}
	if err == nil {
		t.Fatal("CoordinateRefresh called while Shutdown is draining must still be rejected")
	}
	if atomic.LoadInt32(&ran) == 1 {
		t.Fatal("refreshFunc must not run for a CoordinateRefresh call rejected while Shutdown is draining")
	}
}

// With rc.ctx already canceled, executeRefreshAsync must not call refreshFunc: a discarded success
// still consumes a rotating refresh token. rc.cancel() is called directly to bypass the stopChan
// rejection.
func TestFix36_ExecuteRefreshAsyncSkipsRefreshFuncWhenAlreadyCanceled(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	rc := NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), logger)
	rc.cancel()

	var called int32
	_, err := rc.CoordinateRefresh(context.Background(), "fix36-precanceled-session", "fix36-precanceled-token",
		func() (*TokenResponse, error) {
			atomic.StoreInt32(&called, 1)
			return &TokenResponse{AccessToken: "should-be-discarded"}, nil
		})
	if err == nil {
		t.Fatal("waiter of an operation whose context was already canceled must get an error, not a nil result")
	}

	// Give the inner goroutine time to run refreshFunc if it wrongly would.
	time.Sleep(200 * time.Millisecond)
	if atomic.LoadInt32(&called) != 0 {
		t.Fatal("refreshFunc must not be called when rc.ctx is already canceled before the refresh starts")
	}
}

// Shutdown does not cancel rc.ctx until the drain ends, so the pre-start gate must also check
// stopChan: a refresh that passed wg.Add just before stopChan closed must not run. Op A keeps
// Shutdown draining, and op B replays CoordinateRefresh's steps by hand to fix the order.
func TestFix36_PreStartGateStopsRefreshAfterShutdownCloses(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	cfg := DefaultRefreshCoordinatorConfig()
	cfg.RefreshTimeout = shutdownRefreshDrainTimeout + 30*time.Second
	rc := NewRefreshCoordinator(cfg, logger)

	// Op A keeps Shutdown draining, so rc.ctx stays un-canceled.
	aStarted := make(chan struct{})
	aRelease := make(chan struct{})
	var aReleaseOnce sync.Once
	t.Cleanup(func() { aReleaseOnce.Do(func() { close(aRelease) }) })
	go func() {
		_, _ = rc.CoordinateRefresh(context.Background(), "fix36-gate-a-session", "fix36-gate-a-token",
			func() (*TokenResponse, error) {
				close(aStarted)
				<-aRelease
				return &TokenResponse{}, nil
			})
	}()
	select {
	case <-aStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("op A never started")
	}

	// Register op B as CoordinateRefresh does: stopChan check and wg.Add under lifecycleMu.RLock.
	rc.lifecycleMu.RLock()
	select {
	case <-rc.stopChan:
		rc.lifecycleMu.RUnlock()
		t.Fatal("stopChan closed before Shutdown was even called")
	default:
	}
	rc.wg.Add(1)
	rc.lifecycleMu.RUnlock()

	operation, isNew, err := rc.getOrCreateOperation(context.Background(), "fix36-gate-b-session", "fix36-gate-b-hash", "fix36-gate-b-token")
	if err != nil || !isNew {
		t.Fatalf("getOrCreateOperation setup failed: isNew=%v err=%v", isNew, err)
	}

	// Start Shutdown and wait for stopChan to close.
	shutdownDone := make(chan struct{})
	go func() {
		rc.Shutdown()
		close(shutdownDone)
	}()
	select {
	case <-rc.stopChan:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown never closed stopChan")
	}

	// Op B reaches the pre-start gate after stopChan closed; it must not run.
	var calledB int32
	rc.executeRefreshAsync(operation, "fix36-gate-b-session", "fix36-gate-b-hash", func() (*TokenResponse, error) {
		atomic.StoreInt32(&calledB, 1)
		return &TokenResponse{AccessToken: "should-not-run"}, nil
	})
	rc.wg.Done() // mirrors the `defer rc.wg.Done()` around the real goroutine in CoordinateRefresh

	if atomic.LoadInt32(&calledB) != 0 {
		t.Fatal("refreshFunc for an operation not yet started must not run once Shutdown has closed stopChan, even while rc.ctx is still un-canceled")
	}
	operation.mutex.RLock()
	res := operation.result
	operation.mutex.RUnlock()
	if res == nil || res.err == nil {
		t.Fatal("an operation skipped by the pre-start gate must resolve with a shutdown error, not a nil error")
	}

	aReleaseOnce.Do(func() { close(aRelease) })
	select {
	case <-shutdownDone:
	case <-time.After(shutdownRefreshDrainTimeout + 2*time.Second):
		t.Fatal("Shutdown did not return after op A was released")
	}
}

// Shutdown cancels rc.ctx on every path, including a clean drain, or the pre-start gate's
// rc.ctx.Err() check never fires afterwards.
func TestFix36_ShutdownCancelsContextOnEveryPath(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	rc := NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), logger)

	rc.Shutdown()

	if rc.ctx.Err() == nil {
		t.Fatal("rc.ctx must be canceled after Shutdown returns even when nothing was in flight (clean-drain fast path)")
	}
}
