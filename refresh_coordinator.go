package traefikoidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// RefreshCoordinator coalesces concurrent refreshes of one token, rate-limits
// attempts per session and breaks the circuit on provider failures.
type RefreshCoordinator struct {
	// inFlightRefreshes maps tokenHash to *refreshOperation. sync.Map, not a mutex:
	// under Yaegi a global lock serializes all refreshes.
	inFlightRefreshes sync.Map
	// sessionRefreshAttempts maps sessionID to *refreshAttemptTracker, lock-free for
	// the same reason.
	sessionRefreshAttempts sync.Map
	circuitBreaker         *RefreshCircuitBreaker
	metrics                *RefreshMetrics
	logger                 *Logger
	stopChan               chan struct{}
	config                 RefreshCoordinatorConfig
	wg                     sync.WaitGroup
	// ctx parents every refresh timeout. Shutdown cancels it only after
	// shutdownRefreshDrainTimeout.
	ctx    context.Context
	cancel context.CancelFunc
	// lifecycleMu makes "check stopChan, then wg.Add" atomic against Shutdown's
	// close(stopChan), so no Add races a Wait that saw zero.
	lifecycleMu sync.RWMutex
	// shutdownOnce: Shutdown can be called more than once (plugin reload).
	shutdownOnce sync.Once
}

// RefreshCoordinatorConfig configures the coordinator.
type RefreshCoordinatorConfig struct {
	// Maximum refresh attempts per session before giving up
	MaxRefreshAttempts int
	// Time window for refresh attempt tracking
	RefreshAttemptWindow time.Duration
	// Cooldown period after max attempts reached
	RefreshCooldownPeriod time.Duration
	// Maximum concurrent refresh operations
	MaxConcurrentRefreshes int
	// Timeout for individual refresh operations
	RefreshTimeout time.Duration
	// Enable memory pressure detection
	EnableMemoryPressureDetection bool
	// Memory pressure threshold (in MB)
	MemoryPressureThresholdMB uint64
	// Cleanup interval for stale entries
	CleanupInterval time.Duration
	// Delay before a finished operation leaves the dedup map; 0 is immediate.
	DeduplicationCleanupDelay time.Duration
}

// DefaultRefreshCoordinatorConfig returns the defaults.
func DefaultRefreshCoordinatorConfig() RefreshCoordinatorConfig {
	return RefreshCoordinatorConfig{
		MaxRefreshAttempts:            5,
		RefreshAttemptWindow:          5 * time.Minute,
		RefreshCooldownPeriod:         10 * time.Minute,
		MaxConcurrentRefreshes:        10,
		RefreshTimeout:                30 * time.Second,
		EnableMemoryPressureDetection: true,
		MemoryPressureThresholdMB:     500, // 500MB threshold
		CleanupInterval:               1 * time.Minute,
		DeduplicationCleanupDelay:     100 * time.Millisecond, // Default 100ms for production
	}
}

// refreshOperation represents an in-flight refresh operation
type refreshOperation struct {
	startTime    time.Time
	result       *refreshResult
	done         chan struct{}
	refreshToken string
	mutex        sync.RWMutex
	waiterCount  int32
}

// refreshResult contains the result of a refresh operation
type refreshResult struct {
	tokenResponse *TokenResponse
	err           error
	fromCache     bool
}

// attemptState is an immutable snapshot of a session's attempts, replaced by CAS,
// so that no reader sees a half-reset state.
type attemptState struct {
	lastAttemptNano     int64 // UnixNano of last attempt
	windowStartNano     int64 // UnixNano of attempt-window start
	cooldownEndNano     int64 // UnixNano; 0 = not in cooldown
	attempts            int32
	consecutiveFailures int32
}

// refreshAttemptTracker holds the snapshot: readers Load, writers CAS.
type refreshAttemptTracker struct {
	state atomic.Value // *attemptState
}

// stateOf returns the snapshot, or an empty one.
func (t *refreshAttemptTracker) stateOf() *attemptState {
	if v := t.state.Load(); v != nil {
		s, _ := v.(*attemptState)
		if s != nil {
			return s
		}
	}
	return &attemptState{}
}

// RefreshMetrics tracks coordinator performance metrics
type RefreshMetrics struct {
	totalRefreshRequests     int64
	deduplicatedRequests     int64
	successfulRefreshes      int64
	failedRefreshes          int64
	circuitBreakerTrips      int64
	memoryPressureEvents     int64
	cooldownsTriggered       int64
	currentInFlightRefreshes int32
}

// RefreshCircuitBreaker is the refresh breaker; all fields are atomic, as a lock
// per request is costly under Yaegi.
type RefreshCircuitBreaker struct {
	lastFailureNano int64 // atomic, UnixNano of most recent failure
	lastSuccessNano int64 // atomic, UnixNano of most recent success
	config          RefreshCircuitBreakerConfig
	state           int32 // atomic: 0=closed, 1=open, 2=half-open
	failures        int32 // atomic
}

// RefreshCircuitBreakerConfig configures the refresh circuit breaker
type RefreshCircuitBreakerConfig struct {
	MaxFailures      int
	OpenDuration     time.Duration
	HalfOpenRequests int
}

// NewRefreshCoordinator creates a new refresh coordinator
func NewRefreshCoordinator(config RefreshCoordinatorConfig, logger *Logger) *RefreshCoordinator {
	if logger == nil {
		logger = GetSingletonNoOpLogger()
	}

	ctx, cancel := context.WithCancel(context.Background())

	rc := &RefreshCoordinator{
		config:   config,
		metrics:  &RefreshMetrics{},
		logger:   logger,
		stopChan: make(chan struct{}),
		ctx:      ctx,
		cancel:   cancel,
		circuitBreaker: &RefreshCircuitBreaker{
			config: RefreshCircuitBreakerConfig{
				MaxFailures:      3,
				OpenDuration:     30 * time.Second,
				HalfOpenRequests: 1,
			},
		},
	}

	// Start cleanup goroutine
	rc.wg.Add(1)
	go rc.cleanupRoutine()

	return rc
}

// CoordinateRefresh runs one refresh per token and shares the result.
func (rc *RefreshCoordinator) CoordinateRefresh(
	ctx context.Context,
	sessionID string,
	refreshToken string,
	refreshFunc func() (*TokenResponse, error),
) (*TokenResponse, error) {
	// Increment total request count
	atomic.AddInt64(&rc.metrics.totalRefreshRequests, 1)

	// Check circuit breaker first
	if !rc.circuitBreaker.AllowRequest() {
		atomic.AddInt64(&rc.metrics.circuitBreakerTrips, 1)
		return nil, fmt.Errorf("refresh circuit breaker is open due to repeated failures")
	}

	// Create hash of refresh token for deduplication
	tokenHash := rc.hashRefreshToken(refreshToken)

	// Add to the WaitGroup before registering the operation, or a concurrent Shutdown
	// could miss it. Done is balanced on every path. lifecycleMu makes the stopChan
	// check and Add atomic.
	rc.lifecycleMu.RLock()
	select {
	case <-rc.stopChan:
		rc.lifecycleMu.RUnlock()
		return nil, fmt.Errorf("refresh coordinator is shutting down")
	default:
	}
	rc.wg.Add(1)
	rc.lifecycleMu.RUnlock()

	operation, isNew, err := rc.getOrCreateOperation(ctx, sessionID, tokenHash, refreshToken)

	if err != nil {
		// Operation creation was rejected (rate limit, memory pressure, concurrent limit)
		rc.wg.Done() // no goroutine launched
		return nil, err
	}

	if isNew {
		// Tracked by wg so that Shutdown waits for it.
		go func() {
			defer rc.wg.Done()
			rc.executeRefreshAsync(operation, sessionID, tokenHash, refreshFunc) // detached from the request ctx on purpose; bounded by rc.ctx (canceled once Shutdown's drain cap elapses) and RefreshTimeout
		}()
	} else {
		// Joined existing operation - this is a deduplicated request
		atomic.AddInt64(&rc.metrics.deduplicatedRequests, 1)
		rc.wg.Done() // joined an existing op; no goroutine tracked here
	}

	// Wait for the operation to complete
	select {
	case <-operation.done:
		// Get the result
		operation.mutex.RLock()
		result := operation.result
		operation.mutex.RUnlock()

		if result != nil {
			// Breaker and session outcomes are recorded once per operation
			// (executeRefreshAsync), not per waiter, or N waiters count N failures.
			if result.err != nil {
				atomic.AddInt64(&rc.metrics.failedRefreshes, 1)
			} else {
				atomic.AddInt64(&rc.metrics.successfulRefreshes, 1)
			}
			return result.tokenResponse, result.err
		}
		return nil, fmt.Errorf("refresh operation completed without result")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// getOrCreateOperation returns (op, true) for the leader, (op, false) for a joiner
// or an error.
func (rc *RefreshCoordinator) getOrCreateOperation(
	_ context.Context,
	sessionID string,
	tokenHash string,
	refreshToken string,
) (*refreshOperation, bool, error) {
	// Build the candidate first, so LoadOrStore registers it atomically.
	candidate := &refreshOperation{
		refreshToken: refreshToken,
		done:         make(chan struct{}),
		startTime:    time.Now(),
		waiterCount:  1,
	}

	if existing, loaded := rc.inFlightRefreshes.LoadOrStore(tokenHash, candidate); loaded {
		existingOp, ok := existing.(*refreshOperation)
		if !ok {
			// Checked assertion: a bug elsewhere must not panic in the interpreter.
			return nil, false, fmt.Errorf("inFlightRefreshes corrupt: unexpected type %T", existing)
		}
		if existingOp.refreshToken == refreshToken {
			atomic.AddInt32(&existingOp.waiterCount, 1)
			return existingOp, false, nil
		}
		// Different refresh token for same hash - should not happen
		return nil, false, fmt.Errorf("refresh token mismatch")
	}

	// Leader: if a gate fails, remove the entry and tell any joiners.
	if err := rc.applyLeaderGates(sessionID); err != nil {
		rc.failCandidate(tokenHash, candidate, err)
		return nil, false, err
	}

	// Increment first, undo on overshoot: the count never settles above
	// MaxConcurrentRefreshes.
	newCount := atomic.AddInt32(&rc.metrics.currentInFlightRefreshes, 1)
	if int(newCount) > rc.config.MaxConcurrentRefreshes {
		atomic.AddInt32(&rc.metrics.currentInFlightRefreshes, -1)
		err := fmt.Errorf("maximum concurrent refresh operations reached")
		rc.failCandidate(tokenHash, candidate, err)
		return nil, false, err
	}

	return candidate, true, nil
}

// applyLeaderGates checks cooldown, rate limit and memory. Only the leader runs
// it.
func (rc *RefreshCoordinator) applyLeaderGates(sessionID string) error {
	// Check cooldown before counting the attempt, or a burst passes the limit before
	// anyone sees it.
	if rc.isInCooldown(sessionID) {
		atomic.AddInt64(&rc.metrics.cooldownsTriggered, 1)
		return fmt.Errorf("refresh attempts exceeded for session, in cooldown period")
	}
	if rc.config.EnableMemoryPressureDetection && rc.isUnderMemoryPressure() {
		atomic.AddInt64(&rc.metrics.memoryPressureEvents, 1)
		return fmt.Errorf("system under memory pressure, refresh denied")
	}
	rc.recordRefreshAttempt(sessionID)
	return nil
}

// failCandidate removes the leader's operation and reports err to joiners.
func (rc *RefreshCoordinator) failCandidate(tokenHash string, op *refreshOperation, err error) {
	rc.inFlightRefreshes.Delete(tokenHash)
	op.mutex.Lock()
	op.result = &refreshResult{err: err}
	op.mutex.Unlock()
	close(op.done)
}

// executeRefreshAsync performs the actual refresh operation asynchronously
func (rc *RefreshCoordinator) executeRefreshAsync(
	operation *refreshOperation,
	sessionID string,
	tokenHash string,
	refreshFunc func() (*TokenResponse, error),
) {
	defer func() {
		// Signal completion to all waiters
		close(operation.done)

		rc.scheduleDelayedCleanup(tokenHash)
	}()

	// Derived from rc.ctx, not Background: bounded by RefreshTimeout or Shutdown's
	// drain cap.
	refreshCtx, cancel := context.WithTimeout(rc.ctx, rc.config.RefreshTimeout)
	defer cancel()

	// Execute refresh in goroutine to respect timeout
	resultChan := make(chan struct {
		resp *TokenResponse
		err  error
	}, 1)

	// refreshFunc takes no context: after a timeout this untracked goroutine runs on,
	// bounded by the HTTP client timeout, and its result is dropped.
	go func() {
		// Do not start a refresh once Shutdown began: it would spend a rotating token.
		// ctx stays uncanceled during the drain, so check stopChan.
		select {
		case <-rc.stopChan:
			resultChan <- struct {
				resp *TokenResponse
				err  error
			}{nil, fmt.Errorf("refresh coordinator is shutting down")}
			return
		default:
		}
		// A canceled ctx means nobody reads the result: skip the grant, which would spend
		// the rotating token.
		if rc.ctx.Err() != nil {
			return
		}
		resp, err := refreshFunc()
		select {
		case resultChan <- struct {
			resp *TokenResponse
			err  error
		}{resp, err}:
		case <-refreshCtx.Done():
		}
	}()

	select {
	case result := <-resultChan:
		// Store result for all waiters
		operation.mutex.Lock()
		operation.result = &refreshResult{
			tokenResponse: result.resp,
			err:           result.err,
			fromCache:     false,
		}
		operation.mutex.Unlock()
	case <-refreshCtx.Done():
		// Report timeout and shutdown apart.
		var opErr error
		if rc.ctx.Err() != nil {
			opErr = fmt.Errorf("refresh coordinator is shutting down: %w", rc.ctx.Err())
		} else {
			opErr = fmt.Errorf("refresh operation timed out after %v", rc.config.RefreshTimeout)
		}
		operation.mutex.Lock()
		operation.result = &refreshResult{
			tokenResponse: nil,
			err:           opErr,
			fromCache:     false,
		}
		operation.mutex.Unlock()
	}

	// Once per operation, not per waiter.
	if err := operation.result.err; err != nil {
		// A rejected grant concerns one user. It must not open the breaker
		// that all users share.
		if rejectedByProvider(err) {
			rc.circuitBreaker.recordAnswered()
		} else {
			rc.circuitBreaker.RecordFailure()
		}
		rc.recordRefreshFailure(sessionID)
	} else {
		rc.circuitBreaker.RecordSuccess()
		rc.recordRefreshSuccess(sessionID)
	}
}

// scheduleDelayedCleanup uses a timer. Duplicate timers are harmless, since
// performCleanup is idempotent.
func (rc *RefreshCoordinator) scheduleDelayedCleanup(tokenHash string) {
	delay := rc.config.DeduplicationCleanupDelay
	if delay <= 0 {
		rc.performCleanup(tokenHash)
		return
	}
	time.AfterFunc(delay, func() { rc.performCleanup(tokenHash) })
}

// performCleanup removes the operation; the counter drops only for the caller
// that removed it.
func (rc *RefreshCoordinator) performCleanup(tokenHash string) {
	if _, existed := rc.inFlightRefreshes.LoadAndDelete(tokenHash); existed {
		atomic.AddInt32(&rc.metrics.currentInFlightRefreshes, -1)
	}
}

// trackerFromMapValue asserts the map value.
func trackerFromMapValue(v interface{}) *refreshAttemptTracker {
	t, _ := v.(*refreshAttemptTracker)
	return t
}

func (rc *RefreshCoordinator) getOrCreateTracker(sessionID string) *refreshAttemptTracker {
	if v, ok := rc.sessionRefreshAttempts.Load(sessionID); ok {
		return trackerFromMapValue(v)
	}
	fresh := &refreshAttemptTracker{}
	fresh.state.Store(&attemptState{windowStartNano: time.Now().UnixNano()})
	actual, _ := rc.sessionRefreshAttempts.LoadOrStore(sessionID, fresh)
	return trackerFromMapValue(actual)
}

// mutateState applies mutate by CAS. mutate must be pure; returning nil skips the
// update.
func (t *refreshAttemptTracker) mutateState(mutate func(cur *attemptState) *attemptState) *attemptState {
	for {
		cur := t.stateOf()
		next := mutate(cur)
		if next == nil {
			return cur
		}
		if t.state.CompareAndSwap(cur, next) {
			return next
		}
	}
}

// isInCooldown reports cooldown and starts a new window once it expired.
func (rc *RefreshCoordinator) isInCooldown(sessionID string) bool {
	v, ok := rc.sessionRefreshAttempts.Load(sessionID)
	if !ok {
		return false // No tracker means first attempt, not in cooldown
	}
	tracker := trackerFromMapValue(v)
	now := time.Now()
	nowNano := now.UnixNano()
	maxAttempts := rc.config.MaxRefreshAttempts
	window := rc.config.RefreshAttemptWindow
	cooldownPeriod := rc.config.RefreshCooldownPeriod

	cur := tracker.stateOf()

	// Already in cooldown?
	if cur.cooldownEndNano != 0 {
		if nowNano <= cur.cooldownEndNano {
			return true // still in cooldown
		}
		// Cooldown expired: restart the window with one attempt.
		tracker.mutateState(func(s *attemptState) *attemptState {
			if s.cooldownEndNano == 0 || nowNano <= s.cooldownEndNano {
				return nil // someone else already reset, or back in cooldown
			}
			return &attemptState{
				windowStartNano: nowNano,
			}
		})
		return false
	}

	// Window expired?
	if time.Duration(nowNano-cur.windowStartNano) > window {
		tracker.mutateState(func(s *attemptState) *attemptState {
			if time.Duration(nowNano-s.windowStartNano) <= window {
				return nil
			}
			next := *s
			next.windowStartNano = nowNano
			next.attempts = 0
			return &next
		})
		return false
	}

	// Just exceeded attempt limit?
	if int(cur.attempts) >= maxAttempts {
		end := now.Add(cooldownPeriod).UnixNano()
		published := tracker.mutateState(func(s *attemptState) *attemptState {
			if s.cooldownEndNano != 0 {
				return nil
			}
			next := *s
			next.cooldownEndNano = end
			return &next
		})
		if published.cooldownEndNano == end {
			rc.logger.Infof("Session %s entering refresh cooldown after %d attempts",
				sessionID, published.attempts)
		}
		return true
	}

	return false
}

// recordRefreshAttempt counts an attempt.
func (rc *RefreshCoordinator) recordRefreshAttempt(sessionID string) {
	tracker := rc.getOrCreateTracker(sessionID)
	nowNano := time.Now().UnixNano()
	tracker.mutateState(func(s *attemptState) *attemptState {
		next := *s
		next.attempts++
		next.lastAttemptNano = nowNano
		return &next
	})
}

// recordRefreshSuccess resets consecutiveFailures.
func (rc *RefreshCoordinator) recordRefreshSuccess(sessionID string) {
	v, ok := rc.sessionRefreshAttempts.Load(sessionID)
	if !ok {
		return
	}
	trackerFromMapValue(v).mutateState(func(s *attemptState) *attemptState {
		if s.consecutiveFailures == 0 {
			return nil
		}
		next := *s
		next.consecutiveFailures = 0
		return &next
	})
}

// recordRefreshFailure increments consecutiveFailures.
func (rc *RefreshCoordinator) recordRefreshFailure(sessionID string) {
	v, ok := rc.sessionRefreshAttempts.Load(sessionID)
	if !ok {
		return
	}
	trackerFromMapValue(v).mutateState(func(s *attemptState) *attemptState {
		next := *s
		next.consecutiveFailures++
		return &next
	})
}

// hashRefreshToken creates a hash of the refresh token for deduplication
func (rc *RefreshCoordinator) hashRefreshToken(token string) string {
	return refreshCoordinatorSessionID(token)
}

// refreshCoordinatorSessionID is sha256 of the refresh token, so each rotation
// gets its own attempt budget.
func refreshCoordinatorSessionID(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// shutdownRefreshDrainTimeout bounds Shutdown. A refresh already sent to the IdP
// may deliver: dropping it would waste a one-time refresh token.
const shutdownRefreshDrainTimeout = 5 * time.Second

// refreshCoordinatorWaitTimeout caps how long a request may wait for a
// coordinated refresh result. It is wider than RefreshTimeout so a follower
// always sees the leader's result instead of timing out independently.
const refreshCoordinatorWaitTimeout = 35 * time.Second

// isUnderMemoryPressure reports a heap above MemoryPressureThresholdMB.
func (rc *RefreshCoordinator) isUnderMemoryPressure() bool {
	monitor := GetGlobalMemoryMonitor()
	if monitor == nil {
		return false
	}
	stats := monitor.GetCurrentStats()
	if stats == nil || rc.config.MemoryPressureThresholdMB == 0 {
		return false
	}
	return stats.HeapAllocBytes > rc.config.MemoryPressureThresholdMB*1024*1024
}

// cleanupRoutine periodically cleans up stale tracking entries
func (rc *RefreshCoordinator) cleanupRoutine() {
	defer rc.wg.Done()

	ticker := time.NewTicker(rc.config.CleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rc.cleanupStaleEntries()
		case <-rc.stopChan:
			return
		}
	}
}

// cleanupStaleEntries removes old trackers; safe against concurrent use.
func (rc *RefreshCoordinator) cleanupStaleEntries() {
	now := time.Now()
	cutoff := now.Add(-2 * rc.config.RefreshAttemptWindow).UnixNano()
	nowNano := now.UnixNano()
	rc.sessionRefreshAttempts.Range(func(key, value interface{}) bool {
		tracker := trackerFromMapValue(value)
		if tracker == nil {
			return true
		}
		st := tracker.stateOf()
		if st.lastAttemptNano < cutoff && st.cooldownEndNano <= nowNano {
			// Compare-and-delete: a concurrent caller may have replaced it.
			rc.sessionRefreshAttempts.CompareAndDelete(key, value)
		}
		return true
	})
}

// GetMetrics returns current coordinator metrics
func (rc *RefreshCoordinator) GetMetrics() map[string]interface{} {
	return map[string]interface{}{
		"total_requests":         atomic.LoadInt64(&rc.metrics.totalRefreshRequests),
		"deduplicated_requests":  atomic.LoadInt64(&rc.metrics.deduplicatedRequests),
		"successful_refreshes":   atomic.LoadInt64(&rc.metrics.successfulRefreshes),
		"failed_refreshes":       atomic.LoadInt64(&rc.metrics.failedRefreshes),
		"circuit_breaker_trips":  atomic.LoadInt64(&rc.metrics.circuitBreakerTrips),
		"memory_pressure_events": atomic.LoadInt64(&rc.metrics.memoryPressureEvents),
		"cooldowns_triggered":    atomic.LoadInt64(&rc.metrics.cooldownsTriggered),
		"current_inflight":       atomic.LoadInt32(&rc.metrics.currentInFlightRefreshes),
		"circuit_breaker_state":  rc.circuitBreaker.GetState(),
	}
}

// Shutdown waits for in-flight refreshes up to shutdownRefreshDrainTimeout, then
// cancels rc.ctx; it is always canceled on return. It does not cancel up front,
// which would discard responses the IdP already issued. Cleanup timers are left to
// fire.
func (rc *RefreshCoordinator) Shutdown() {
	rc.shutdownOnce.Do(func() {
		// Under lifecycleMu, so every wg.Add has happened.
		rc.lifecycleMu.Lock()
		close(rc.stopChan)
		rc.lifecycleMu.Unlock()

		defer rc.cancel()

		// Wait for the tracked goroutines, bounded.
		waitDone := make(chan struct{})
		go func() {
			rc.wg.Wait()
			close(waitDone)
		}()

		select {
		case <-waitDone:
			return
		case <-time.After(shutdownRefreshDrainTimeout):
		}

		// Cap elapsed: cancel rc.ctx to stop waiting. The calls themselves run on.
		rc.cancel()

		// Wait for the aborted goroutines to record and call Done.
		<-waitDone
	})
}

// AllowRequest reports whether the circuit breaker allows a request. Lock-free.
func (cb *RefreshCircuitBreaker) AllowRequest() bool {
	switch atomic.LoadInt32(&cb.state) {
	case 0: // closed
		return true
	case 1: // open
		lastFail := atomic.LoadInt64(&cb.lastFailureNano)
		return cb.claimProbe(lastFail)
	case 2: // half-open: one probe at a time; a stale probe is replaced
		return cb.claimProbe(atomic.LoadInt64(&cb.lastFailureNano))
	default:
		return false
	}
}

// claimProbe admits one probe when OpenDuration has passed since lastFail.
// The CAS on lastFailureNano makes the claim exclusive and restarts the clock.
func (cb *RefreshCircuitBreaker) claimProbe(lastFail int64) bool {
	now := time.Now().UnixNano()
	if time.Duration(now-lastFail) <= cb.config.OpenDuration {
		return false
	}
	if !atomic.CompareAndSwapInt64(&cb.lastFailureNano, lastFail, now) {
		return false
	}
	atomic.StoreInt32(&cb.state, 2)
	return true
}

// RecordSuccess records a successful operation. Lock-free.
func (cb *RefreshCircuitBreaker) RecordSuccess() {
	switch atomic.LoadInt32(&cb.state) {
	case 2: // half-open -> close
		atomic.StoreInt32(&cb.state, 0)
		atomic.StoreInt32(&cb.failures, 0)
	case 0: // closed
		atomic.StoreInt32(&cb.failures, 0)
	}
	atomic.StoreInt64(&cb.lastSuccessNano, time.Now().UnixNano())
}

// rejectedByProvider reports a client error other than 408 and 429.
func rejectedByProvider(err error) bool {
	httpErr, ok := asHTTPError(err)
	return ok && isTerminalClientError(httpErr)
}

// recordAnswered closes a half-open breaker: the provider answers the probe.
// It keeps the failure count of a closed breaker.
func (cb *RefreshCircuitBreaker) recordAnswered() {
	if atomic.CompareAndSwapInt32(&cb.state, 2, 0) {
		atomic.StoreInt32(&cb.failures, 0)
	}
}

// RecordFailure records a failed operation. Lock-free.
func (cb *RefreshCircuitBreaker) RecordFailure() {
	failures := atomic.AddInt32(&cb.failures, 1)
	atomic.StoreInt64(&cb.lastFailureNano, time.Now().UnixNano())

	switch atomic.LoadInt32(&cb.state) {
	case 0:
		if int(failures) >= cb.config.MaxFailures {
			atomic.StoreInt32(&cb.state, 1)
		}
	case 2:
		// Half-open probe failed -> back to open.
		atomic.StoreInt32(&cb.state, 1)
	}
}

// GetState returns the current state of the circuit breaker
func (cb *RefreshCircuitBreaker) GetState() string {
	state := atomic.LoadInt32(&cb.state)
	switch state {
	case 0:
		return "closed"
	case 1:
		return "open"
	case 2:
		return "half-open"
	default:
		return "unknown"
	}
}
