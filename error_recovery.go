package traefikoidc

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrorRecoveryMechanism is the common contract of the resilience patterns.
type ErrorRecoveryMechanism interface {
	ExecuteWithContext(ctx context.Context, fn func() error) error
	GetMetrics() map[string]interface{}
	Reset()
	IsAvailable() bool
}

// BaseRecoveryMechanism holds shared counters, timestamps and logging.
type BaseRecoveryMechanism struct {
	startTime       time.Time
	lastFailureTime time.Time
	lastSuccessTime time.Time
	logger          *Logger
	name            string
	totalRequests   int64
	totalFailures   int64
	totalSuccesses  int64
	// mutex guards the timestamps.
	mutex sync.RWMutex
}

// NewBaseRecoveryMechanism creates a base mechanism; a nil logger is a no-op.
func NewBaseRecoveryMechanism(name string, logger *Logger) *BaseRecoveryMechanism {
	if logger == nil {
		logger = GetSingletonNoOpLogger()
	}

	return &BaseRecoveryMechanism{
		name:      name,
		logger:    logger,
		startTime: time.Now(),
	}
}

// RecordRequest counts a request.
func (b *BaseRecoveryMechanism) RecordRequest() {
	atomic.AddInt64(&b.totalRequests, 1)
}

// RecordSuccess counts a success.
func (b *BaseRecoveryMechanism) RecordSuccess() {
	atomic.AddInt64(&b.totalSuccesses, 1)

	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.lastSuccessTime = time.Now()
}

// RecordFailure counts a failure.
func (b *BaseRecoveryMechanism) RecordFailure() {
	atomic.AddInt64(&b.totalFailures, 1)

	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.lastFailureTime = time.Now()
}

// GetBaseMetrics returns counters, rates and timestamps.
func (b *BaseRecoveryMechanism) GetBaseMetrics() map[string]interface{} {
	b.mutex.RLock()
	defer b.mutex.RUnlock()

	metrics := map[string]interface{}{
		"total_requests":  atomic.LoadInt64(&b.totalRequests),
		"total_failures":  atomic.LoadInt64(&b.totalFailures),
		"total_successes": atomic.LoadInt64(&b.totalSuccesses),
		"uptime_seconds":  time.Since(b.startTime).Seconds(),
		"name":            b.name,
	}

	if !b.lastFailureTime.IsZero() {
		metrics["last_failure_time"] = b.lastFailureTime.Format(time.RFC3339)
		metrics["seconds_since_last_failure"] = time.Since(b.lastFailureTime).Seconds()
	}

	if !b.lastSuccessTime.IsZero() {
		metrics["last_success_time"] = b.lastSuccessTime.Format(time.RFC3339)
		metrics["seconds_since_last_success"] = time.Since(b.lastSuccessTime).Seconds()
	}

	totalReq, _ := metrics["total_requests"].(int64)   // Safe to ignore: type assertion with fallback
	totalSucc, _ := metrics["total_successes"].(int64) // Safe to ignore: type assertion with fallback
	if totalReq > 0 {
		successRate := float64(totalSucc) / float64(totalReq)
		metrics["success_rate"] = successRate
	} else {
		metrics["success_rate"] = 1.0
	}

	return metrics
}

// LogInfo logs with the mechanism name.
func (b *BaseRecoveryMechanism) LogInfo(format string, args ...interface{}) {
	if b.logger != nil {
		b.logger.Infof("%s: "+format, append([]interface{}{b.name}, args...)...)
	}
}

// LogError logs with the mechanism name.
func (b *BaseRecoveryMechanism) LogError(format string, args ...interface{}) {
	if b.logger != nil {
		b.logger.Errorf("%s: "+format, append([]interface{}{b.name}, args...)...)
	}
}

// LogDebug logs with the mechanism name.
func (b *BaseRecoveryMechanism) LogDebug(format string, args ...interface{}) {
	if b.logger != nil {
		b.logger.Debugf("%s: "+format, append([]interface{}{b.name}, args...)...)
	}
}

// CircuitBreakerState is the breaker state.
type CircuitBreakerState int

const (
	CircuitBreakerClosed CircuitBreakerState = iota
	CircuitBreakerOpen
	CircuitBreakerHalfOpen
)

// CircuitBreaker blocks calls to a failing service until it recovers.
type CircuitBreaker struct {
	*BaseRecoveryMechanism
	maxFailures int
	// timeout is the Open time before HalfOpen.
	timeout time.Duration
	// resetTimeout is the HalfOpen time before a success closes the circuit.
	resetTimeout time.Duration
	state        CircuitBreakerState
	// failures counts consecutive failures.
	failures      int64
	halfOpenSince time.Time
	// openedAt is set only on a transition into Open. The open timer must not use
	// lastFailureTime: each rejection would re-arm it and the circuit never leaves Open.
	openedAt time.Time
}

// CircuitBreakerConfig configures a breaker.
type CircuitBreakerConfig struct {
	MaxFailures  int           `json:"max_failures"`
	Timeout      time.Duration `json:"timeout"`
	ResetTimeout time.Duration `json:"reset_timeout"`
}

// DefaultCircuitBreakerConfig returns the defaults.
func DefaultCircuitBreakerConfig() CircuitBreakerConfig {
	return CircuitBreakerConfig{
		MaxFailures:  2,
		Timeout:      60 * time.Second,
		ResetTimeout: 30 * time.Second,
	}
}

// NewCircuitBreaker returns a closed breaker.
func NewCircuitBreaker(config CircuitBreakerConfig, logger *Logger) *CircuitBreaker {
	return &CircuitBreaker{
		BaseRecoveryMechanism: NewBaseRecoveryMechanism("circuit-breaker", logger),
		maxFailures:           config.MaxFailures,
		timeout:               config.Timeout,
		resetTimeout:          config.ResetTimeout,
		state:                 CircuitBreakerClosed,
	}
}

// ExecuteWithContext runs fn through the breaker.
func (cb *CircuitBreaker) ExecuteWithContext(ctx context.Context, fn func() error) error {
	cb.RecordRequest()

	if !cb.allowRequest() {
		// Count a rejection as a failure for success_rate, without RecordFailure, which
		// would set lastFailureTime.
		atomic.AddInt64(&cb.totalFailures, 1)
		return fmt.Errorf("circuit breaker is open")
	}

	err := fn()
	if err != nil {
		// A per-user client error (4xx but 429 and 408) must not trip or reopen the
		// circuit; it still counts in the metrics.
		if !isTerminalClientError(err) {
			cb.recordFailure()
		}
		cb.RecordFailure()
		return err
	}

	cb.recordSuccess()
	cb.RecordSuccess()
	return nil
}

// isTerminalClientError reports a 4xx HTTPError other than 429 and 408, which
// signal an overloaded service. Keep the plain type assertion: under Yaegi
// errors.As panics when the target type is interpreted. The error arrives
// unwrapped from exchangeTokens.
func isTerminalClientError(err error) bool {
	httpErr, ok := err.(*HTTPError)
	if !ok {
		return false
	}
	return httpErr.StatusCode >= 400 && httpErr.StatusCode < 500 &&
		httpErr.StatusCode != 429 && httpErr.StatusCode != 408
}

// Execute is ExecuteWithContext without a context.
func (cb *CircuitBreaker) Execute(fn func() error) error {
	return cb.ExecuteWithContext(context.Background(), fn)
}

// allowRequest applies the state and moves Open to HalfOpen after timeout.
func (cb *CircuitBreaker) allowRequest() bool {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	now := time.Now()

	switch cb.state {
	case CircuitBreakerClosed:
		return true

	case CircuitBreakerOpen:
		if now.Sub(cb.openedAt) > cb.timeout {
			cb.state = CircuitBreakerHalfOpen
			cb.halfOpenSince = now
			cb.logger.Infof("Circuit breaker transitioning to half-open state")
			return true
		}
		return false

	case CircuitBreakerHalfOpen:
		return true

	default:
		return false
	}
}

// recordFailure counts a failure and may open the circuit.
func (cb *CircuitBreaker) recordFailure() {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	cb.failures++

	switch cb.state {
	case CircuitBreakerClosed:
		if cb.failures >= int64(cb.maxFailures) {
			cb.state = CircuitBreakerOpen
			cb.openedAt = time.Now()
			cb.LogError("Circuit breaker opened after %d failures", cb.failures)
		}

	case CircuitBreakerHalfOpen:
		cb.state = CircuitBreakerOpen
		cb.openedAt = time.Now()
		cb.LogError("Circuit breaker returned to open state after failure in half-open")
	}
}

// recordSuccess resets failures and may close the circuit.
func (cb *CircuitBreaker) recordSuccess() {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	switch cb.state {
	case CircuitBreakerHalfOpen:
		// Close only after resetTimeout in HalfOpen, so one stray success cannot bounce
		// the circuit.
		if time.Since(cb.halfOpenSince) < cb.resetTimeout {
			return
		}
		cb.failures = 0
		cb.state = CircuitBreakerClosed
		cb.LogInfo("Circuit breaker closed after successful request in half-open state")

	case CircuitBreakerClosed:
		cb.failures = 0
	}
}

// GetState returns the state.
func (cb *CircuitBreaker) GetState() CircuitBreakerState {
	cb.mutex.RLock()
	defer cb.mutex.RUnlock()
	return cb.state
}

// Reset closes the circuit.
func (cb *CircuitBreaker) Reset() {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	cb.state = CircuitBreakerClosed
	atomic.StoreInt64(&cb.failures, 0)
	cb.LogInfo("Circuit breaker has been reset")
}

// IsAvailable reports whether a request would be admitted.
func (cb *CircuitBreaker) IsAvailable() bool {
	cb.mutex.Lock()
	defer cb.mutex.Unlock()

	switch cb.state {
	case CircuitBreakerClosed:
		return true
	case CircuitBreakerHalfOpen:
		return true
	case CircuitBreakerOpen:
		// Do not transition here: allowRequest does it.
		return time.Since(cb.openedAt) > cb.timeout
	default:
		return false
	}
}

// GetMetrics returns state, config and base metrics.
func (cb *CircuitBreaker) GetMetrics() map[string]interface{} {
	cb.mutex.RLock()
	state := cb.state
	failures := cb.failures
	cb.mutex.RUnlock()

	metrics := cb.GetBaseMetrics()

	stateStr := "unknown"
	switch state {
	case CircuitBreakerClosed:
		stateStr = "closed"
	case CircuitBreakerOpen:
		stateStr = "open"
	case CircuitBreakerHalfOpen:
		stateStr = "half-open"
	}

	metrics["state"] = stateStr
	metrics["max_failures"] = cb.maxFailures
	metrics["current_failures"] = failures
	metrics["timeout_ms"] = cb.timeout.Milliseconds()
	metrics["reset_timeout_ms"] = cb.resetTimeout.Milliseconds()

	return metrics
}

// RetryConfig configures retry and backoff.
type RetryConfig struct {
	RetryableErrors []string `json:"retryable_errors"`
	// Retried although below 500 and not 429.
	RetryableStatusCodes []int         `json:"retryable_status_codes"`
	MaxAttempts          int           `json:"max_attempts"`
	InitialDelay         time.Duration `json:"initial_delay"`
	MaxDelay             time.Duration `json:"max_delay"`
	BackoffFactor        float64       `json:"backoff_factor"`
	EnableJitter         bool          `json:"enable_jitter"`
}

// DefaultRetryConfig returns backoff with jitter.
func DefaultRetryConfig() RetryConfig {
	return RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  100 * time.Millisecond,
		MaxDelay:      5 * time.Second,
		BackoffFactor: 2.0,
		EnableJitter:  true,
		RetryableErrors: []string{
			"connection refused",
			"timeout",
			"temporary failure",
			"network unreachable",
		},
	}
}

// MetadataFetchRetryConfig retries harder at startup, when Traefik may not yet
// have routes or certificates (issue #90).
func MetadataFetchRetryConfig() RetryConfig {
	return RetryConfig{
		MaxAttempts:   10,               // More attempts for startup scenarios
		InitialDelay:  1 * time.Second,  // 1 second between attempts as suggested
		MaxDelay:      10 * time.Second, // Cap at 10 seconds
		BackoffFactor: 1.5,              // Gentler backoff for startup
		EnableJitter:  true,             // Prevent thundering herd
		RetryableErrors: []string{
			"connection refused",
			"timeout",
			"temporary failure",
			"network unreachable",
			"EOF",
			"certificate",
			"x509",
			"tls",
		},
		// Traefik answers 404 for a provider router that is not loaded yet
		// (IdP behind the same Traefik, #147).
		RetryableStatusCodes: []int{http.StatusNotFound},
	}
}

// RetryExecutor retries with exponential backoff and jitter.
type RetryExecutor struct {
	*BaseRecoveryMechanism
	config RetryConfig
}

// NewRetryExecutor creates a RetryExecutor.
func NewRetryExecutor(config RetryConfig, logger *Logger) *RetryExecutor {
	return &RetryExecutor{
		BaseRecoveryMechanism: NewBaseRecoveryMechanism("retry-executor", logger),
		config:                config,
	}
}

// ExecuteWithContext runs fn with retries, honoring ctx.
func (re *RetryExecutor) ExecuteWithContext(ctx context.Context, fn func() error) error {
	re.RecordRequest()
	var lastErr error

	for attempt := 1; attempt <= re.config.MaxAttempts; attempt++ {
		err := fn()
		if err == nil {
			if attempt > 1 {
				re.LogInfo("Operation succeeded after %d attempts", attempt)
			}
			re.RecordSuccess()
			return nil
		}

		lastErr = err

		if !re.isRetryableError(err) {
			re.RecordFailure()
			return err
		}

		if attempt == re.config.MaxAttempts {
			re.RecordFailure()
			break
		}

		delay := re.calculateDelay(attempt)
		if attempt == 1 || attempt%3 == 0 {
			re.LogDebug("Retrying operation after %v (attempt %d/%d): %v",
				delay, attempt, re.config.MaxAttempts, err)
		}

		select {
		case <-ctx.Done():
			re.RecordFailure()
			return ctx.Err()
		case <-time.After(delay):
		}
	}

	finalErr := fmt.Errorf("operation failed after %d attempts: %w", re.config.MaxAttempts, lastErr)
	return finalErr
}

// Execute is ExecuteWithContext.
func (re *RetryExecutor) Execute(ctx context.Context, fn func() error) error {
	return re.ExecuteWithContext(ctx, fn)
}

// singleUseRetryableErrors prove the request was never sent.
var singleUseRetryableErrors = []string{
	"connection refused",
	"network unreachable",
	"no route to host",
	"temporary failure",
}

// isNeverSentError reports that a single-use request never reached the server,
// so a retry cannot replay a code or rotated refresh token. An *HTTPError means a
// response arrived (its message carries the body, so do not match text). A
// *net.OpError proves it only for "dial" or "proxyconnect"; "read" and "write" may
// fail after delivery.
func isNeverSentError(err error) bool {
	// Plain type assertion: errors.As panics under Yaegi for an interpreted target.
	if _, ok := err.(*HTTPError); ok {
		return false
	}

	// errors.As is safe here: *net.OpError is a stdlib type.
	var opErr *net.OpError
	if errors.As(err, &opErr) && (opErr.Op == "dial" || opErr.Op == "proxyconnect") {
		return isSubstringMatch(opErr.Error(), singleUseRetryableErrors)
	}

	return false
}

// ExecuteSingleUseWithContext retries only never-sent errors, not timeouts: the
// provider may already have consumed the code.
func (re *RetryExecutor) ExecuteSingleUseWithContext(ctx context.Context, fn func() error) error {
	re.RecordRequest()
	var lastErr error

	for attempt := 1; attempt <= re.config.MaxAttempts; attempt++ {
		err := fn()
		if err == nil {
			if attempt > 1 {
				re.LogInfo("Operation succeeded after %d attempts", attempt)
			}
			re.RecordSuccess()
			return nil
		}

		lastErr = err

		if !isNeverSentError(err) {
			re.RecordFailure()
			return err
		}

		if attempt == re.config.MaxAttempts {
			re.RecordFailure()
			break
		}

		delay := re.calculateDelay(attempt)
		if attempt == 1 || attempt%3 == 0 {
			re.LogDebug("Retrying single-use operation after %v (attempt %d/%d): %v",
				delay, attempt, re.config.MaxAttempts, err)
		}

		select {
		case <-ctx.Done():
			re.RecordFailure()
			return ctx.Err()
		case <-time.After(delay):
		}
	}

	finalErr := fmt.Errorf("operation failed after %d attempts: %w", re.config.MaxAttempts, lastErr)
	return finalErr
}

// isSubstringMatch reports whether s contains a fragment.
func isSubstringMatch(s string, fragments []string) bool {
	lower := strings.ToLower(s)
	for _, frag := range fragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// asHTTPError is errors.As for *HTTPError without errors.As, which panics under
// Yaegi for an interpreted target: it walks Unwrap. Under Yaegi an HTTPError
// wrapped with %w is still not found, so producers must return it unwrapped.
func asHTTPError(err error) (*HTTPError, bool) {
	for err != nil {
		if httpErr, ok := err.(*HTTPError); ok {
			return httpErr, true
		}
		err = errors.Unwrap(err)
	}
	return nil, false
}

// isRetryableError reports whether to retry err.
func (re *RetryExecutor) isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	// Judge a real status before matching text: a 4xx message with "tls", "EOF" or
	// "timeout" must not be retried.
	if statusHTTP, ok := asHTTPError(err); ok && statusHTTP.StatusCode != 0 {
		for _, code := range re.config.RetryableStatusCodes {
			if statusHTTP.StatusCode == code {
				return true
			}
		}
		if statusHTTP.StatusCode < 500 && statusHTTP.StatusCode != 429 {
			return false
		}
	}

	// Traefik default certificate (startup race, issue #90).
	if isTraefikDefaultCertError(err) {
		return true
	}

	if isEOFError(err) {
		return true
	}

	if isCertificateError(err) {
		return true
	}

	errStr := strings.ToLower(err.Error())

	for _, retryableErr := range re.config.RetryableErrors {
		if contains(errStr, strings.ToLower(retryableErr)) {
			return true
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true
		}
		errStr := strings.ToLower(netErr.Error())
		temporaryPatterns := []string{
			"connection refused",
			"connection reset",
			"network is unreachable",
			"no route to host",
			"temporary failure",
			"try again",
			"resource temporarily unavailable",
		}
		for _, pattern := range temporaryPatterns {
			if contains(errStr, pattern) {
				return true
			}
		}
	}

	// asHTTPError also finds a wrapped transient error (but see its Yaegi limit).
	if httpErr, ok := asHTTPError(err); ok {
		status := httpErr.StatusCode
		// StatusCode 0 means HTTPError only carries a message: not retryable.
		return status != 0 && (status >= 500 || status == 429)
	}

	return false
}

// calculateDelay returns the backoff before the next attempt.
func (re *RetryExecutor) calculateDelay(attempt int) time.Duration {
	delay := float64(re.config.InitialDelay) * math.Pow(re.config.BackoffFactor, float64(attempt-1))

	if delay > float64(re.config.MaxDelay) {
		delay = float64(re.config.MaxDelay)
	}

	// #nosec G404 -- math/rand is acceptable for jitter timing, not security-sensitive
	if re.config.EnableJitter {
		jitter := delay * 0.1 * (2.0*rand.Float64() - 1.0)
		delay += jitter
	}

	return time.Duration(delay)
}

// Reset only logs.
func (re *RetryExecutor) Reset() {
	re.LogDebug("Retry executor reset")
}

// IsAvailable is always true.
func (re *RetryExecutor) IsAvailable() bool {
	return true
}

// GetMetrics returns base and retry metrics.
func (re *RetryExecutor) GetMetrics() map[string]interface{} {
	metrics := re.GetBaseMetrics()

	metrics["max_attempts"] = re.config.MaxAttempts
	metrics["initial_delay_ms"] = re.config.InitialDelay.Milliseconds()
	metrics["max_delay_ms"] = re.config.MaxDelay.Milliseconds()
	metrics["backoff_factor"] = re.config.BackoffFactor
	metrics["enable_jitter"] = re.config.EnableJitter
	metrics["retryable_errors"] = re.config.RetryableErrors

	return metrics
}

// HTTPError is an HTTP error with status.
type HTTPError struct {
	Message    string
	StatusCode int
}

// Error implements error.
func (e *HTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
}

// OIDCError is an authentication error with context.
type OIDCError struct {
	Cause   error
	Context map[string]interface{}
	Code    string
	Message string
}

// Error implements error.
func (e *OIDCError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("OIDC error [%s]: %s - caused by: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("OIDC error [%s]: %s", e.Code, e.Message)
}

// Unwrap returns the cause.
func (e *OIDCError) Unwrap() error {
	return e.Cause
}

// SessionError is a session error with context.
type SessionError struct {
	Cause     error
	Operation string
	Message   string
	SessionID string
}

// Error implements error.
func (e *SessionError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("Session error in %s: %s - caused by: %v", e.Operation, e.Message, e.Cause)
	}
	return fmt.Sprintf("Session error in %s: %s", e.Operation, e.Message)
}

// Unwrap returns the cause.
func (e *SessionError) Unwrap() error {
	return e.Cause
}

// TokenError is a token validation or refresh error.
type TokenError struct {
	Cause     error
	TokenType string
	Reason    string
	Message   string
}

// Error implements error.
func (e *TokenError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("Token error (%s) - %s: %s - caused by: %v", e.TokenType, e.Reason, e.Message, e.Cause)
	}
	return fmt.Sprintf("Token error (%s) - %s: %s", e.TokenType, e.Reason, e.Message)
}

// Unwrap returns the cause.
func (e *TokenError) Unwrap() error {
	return e.Cause
}

// NewOIDCError creates an OIDCError.
func NewOIDCError(code, message string, cause error) *OIDCError {
	return &OIDCError{
		Code:    code,
		Message: message,
		Context: make(map[string]interface{}),
		Cause:   cause,
	}
}

// WithContext adds a context value.
func (e *OIDCError) WithContext(key string, value interface{}) *OIDCError {
	e.Context[key] = value
	return e
}

// NewSessionError creates a SessionError.
func NewSessionError(operation, message string, cause error) *SessionError {
	return &SessionError{
		Operation: operation,
		Message:   message,
		Cause:     cause,
	}
}

// WithSessionID sets the session ID.
func (e *SessionError) WithSessionID(sessionID string) *SessionError {
	e.SessionID = sessionID
	return e
}

// NewTokenError creates a TokenError.
func NewTokenError(tokenType, reason, message string, cause error) *TokenError {
	return &TokenError{
		TokenType: tokenType,
		Reason:    reason,
		Message:   message,
		Cause:     cause,
	}
}

// GracefulDegradation runs fallbacks for degraded services and health checks
// their recovery.
type GracefulDegradation struct {
	*BaseRecoveryMechanism
	fallbacks        map[string]func() (interface{}, error)
	healthChecks     map[string]func() bool
	degradedServices map[string]time.Time
	healthCheckTask  *BackgroundTask
	stopChan         chan struct{}
	config           GracefulDegradationConfig
	mutex            sync.RWMutex
	shutdownOnce     sync.Once
	// beforeSharedTaskStop is a test seam run by Close just before the shared task
	// stops.
	beforeSharedTaskStop func()
}

// GracefulDegradationConfig configures GracefulDegradation.
type GracefulDegradationConfig struct {
	HealthCheckInterval time.Duration `json:"health_check_interval"`
	RecoveryTimeout     time.Duration `json:"recovery_timeout"`
	EnableFallbacks     bool          `json:"enable_fallbacks"`
}

// DefaultGracefulDegradationConfig returns the defaults.
func DefaultGracefulDegradationConfig() GracefulDegradationConfig {
	return GracefulDegradationConfig{
		HealthCheckInterval: 30 * time.Second,
		RecoveryTimeout:     5 * time.Minute,
		EnableFallbacks:     true,
	}
}

// gdInstances tracks live instances: one shared task checks all of them and stops
// with the last one.
var gdInstances = struct {
	sync.RWMutex
	set map[*GracefulDegradation]struct{}
}{set: make(map[*GracefulDegradation]struct{})}

// globalHealthCheckMu serializes passes, which run from two goroutines, so
// registered health checks are never concurrent.
var globalHealthCheckMu sync.Mutex

// gdLifecycleMu makes registration atomic against Close's last-instance check and
// task stop, or Close could stop the task that a new instance adopted. The pass
// never takes it, so Close can hold it while Stop waits for a pass.
var gdLifecycleMu sync.Mutex

// globalPerformHealthChecks checks every live instance.
func globalPerformHealthChecks() {
	globalHealthCheckMu.Lock()
	defer globalHealthCheckMu.Unlock()

	gdInstances.RLock()
	instances := make([]*GracefulDegradation, 0, len(gdInstances.set))
	for gd := range gdInstances.set {
		instances = append(instances, gd)
	}
	gdInstances.RUnlock()

	for _, gd := range instances {
		gd.performHealthChecks()
	}
}

// NewGracefulDegradation registers the instance and starts its health checks.
func NewGracefulDegradation(config GracefulDegradationConfig, logger *Logger) *GracefulDegradation {
	gd := &GracefulDegradation{
		BaseRecoveryMechanism: NewBaseRecoveryMechanism("graceful-degradation", logger),
		fallbacks:             make(map[string]func() (interface{}, error)),
		healthChecks:          make(map[string]func() bool),
		degradedServices:      make(map[string]time.Time),
		config:                config,
	}

	gd.stopChan = make(chan struct{})

	// Register before the goroutine starts: a Close right after New must find the
	// instance. This is the only registration.
	gdLifecycleMu.Lock()
	gdInstances.Lock()
	gdInstances.set[gd] = struct{}{}
	gdInstances.Unlock()
	gdLifecycleMu.Unlock()

	go gd.startHealthCheckRoutine()

	return gd
}

// RegisterFallback sets the fallback of a service.
func (gd *GracefulDegradation) RegisterFallback(serviceName string, fallback func() (interface{}, error)) {
	gd.mutex.Lock()
	defer gd.mutex.Unlock()
	gd.fallbacks[serviceName] = fallback
}

// RegisterHealthCheck sets the health check of a service.
func (gd *GracefulDegradation) RegisterHealthCheck(serviceName string, healthCheck func() bool) {
	gd.mutex.Lock()
	defer gd.mutex.Unlock()
	gd.healthChecks[serviceName] = healthCheck
}

// ExecuteWithContext implements ErrorRecoveryMechanism.
func (gd *GracefulDegradation) ExecuteWithContext(ctx context.Context, fn func() error) error {
	gd.RecordRequest()

	_, err := gd.ExecuteWithFallback("default", func() (interface{}, error) {
		return nil, fn()
	})

	if err != nil {
		gd.RecordFailure()
	} else {
		gd.RecordSuccess()
	}

	return err
}

// ExecuteWithFallback runs primary, or the fallback.
func (gd *GracefulDegradation) ExecuteWithFallback(serviceName string, primary func() (interface{}, error)) (interface{}, error) {
	if gd.isServiceDegraded(serviceName) {
		gd.LogInfo("Service %s is degraded, using fallback", serviceName)
		return gd.executeFallback(serviceName)
	}

	result, err := primary()
	if err != nil {
		gd.markServiceDegraded(serviceName)
		gd.LogError("Service %s failed: %v", serviceName, err)

		if gd.config.EnableFallbacks {
			gd.LogInfo("Using fallback for service %s", serviceName)
			return gd.executeFallback(serviceName)
		}

		return nil, err
	}

	return result, nil
}

// isServiceDegraded reports degradation and expires it after the recovery timeout.
func (gd *GracefulDegradation) isServiceDegraded(serviceName string) bool {
	// Write lock: expiry deletes from the map.
	gd.mutex.Lock()
	defer gd.mutex.Unlock()

	degradedTime, exists := gd.degradedServices[serviceName]
	if !exists {
		return false
	}

	if time.Since(degradedTime) > gd.config.RecoveryTimeout {
		delete(gd.degradedServices, serviceName)
		return false
	}

	return true
}

func (gd *GracefulDegradation) markServiceDegraded(serviceName string) {
	gd.mutex.Lock()
	defer gd.mutex.Unlock()

	if _, exists := gd.degradedServices[serviceName]; !exists {
		gd.LogError("Service %s marked as degraded", serviceName)
	}

	gd.degradedServices[serviceName] = time.Now()
}

func (gd *GracefulDegradation) executeFallback(serviceName string) (interface{}, error) {
	gd.mutex.RLock()
	fallback, exists := gd.fallbacks[serviceName]
	gd.mutex.RUnlock()

	if !exists {
		return nil, fmt.Errorf("no fallback available for service %s", serviceName)
	}

	gd.LogInfo("Executing fallback for degraded service %s", serviceName)
	return fallback()
}

// startHealthCheckRoutine creates or adopts the shared health-check task. It runs
// in a goroutine, so Close may have run first: check stopChan under gd.mutex, or
// the task leaks.
func (gd *GracefulDegradation) startHealthCheckRoutine() {
	gd.mutex.Lock()

	select {
	case <-gd.stopChan:
		// Closed already.
		gd.mutex.Unlock()
		return
	default:
	}

	// One shared task runs the global pass. gd.mutex stays held so the stopChan check
	// and the assignment are atomic against Close (the registry uses another lock).
	registry := GetGlobalTaskRegistry()

	task, err := registry.CreateSingletonTask(
		"graceful-degradation-health-check",
		gd.config.HealthCheckInterval,
		globalPerformHealthChecks,
		gd.BaseRecoveryMechanism.logger,
		nil, // No specific wait group
	)

	if err != nil {
		gd.mutex.Unlock()
		gd.BaseRecoveryMechanism.logger.Errorf("Failed to create health check task: %v", err)
		return
	}

	gd.healthCheckTask = task
	gd.mutex.Unlock()

	task.Start()
}

// performHealthChecks runs this instance's health checks.
func (gd *GracefulDegradation) performHealthChecks() {
	gd.mutex.RLock()
	healthChecks := make(map[string]func() bool)
	for k, v := range gd.healthChecks {
		healthChecks[k] = v
	}
	gd.mutex.RUnlock()

	for serviceName, healthCheck := range healthChecks {
		if healthCheck() {
			gd.mutex.Lock()
			if _, wasDegraded := gd.degradedServices[serviceName]; wasDegraded {
				delete(gd.degradedServices, serviceName)
				gd.logger.Infof("Service %s recovered from degraded state", serviceName)
			}
			gd.mutex.Unlock()
		} else {
			gd.markServiceDegraded(serviceName)
		}
	}
}

// GetDegradedServices lists degraded services.
func (gd *GracefulDegradation) GetDegradedServices() []string {
	gd.mutex.RLock()
	defer gd.mutex.RUnlock()

	degraded := make([]string, 0, len(gd.degradedServices))
	for serviceName := range gd.degradedServices {
		degraded = append(degraded, serviceName)
	}

	return degraded
}

// Reset clears degradation state.
func (gd *GracefulDegradation) Reset() {
	gd.mutex.Lock()
	defer gd.mutex.Unlock()

	gd.degradedServices = make(map[string]time.Time)
	gd.LogInfo("Graceful degradation state has been reset")
}

// Close unregisters the instance and stops the shared task with the last one.
func (gd *GracefulDegradation) Close() {
	gd.shutdownOnce.Do(func() {
		// Signal under gd.mutex, so an in-flight startHealthCheckRoutine finishes first
		// and cannot start a task that nobody stops. Unlock before stopping: Stop waits
		// for a pass that takes gd.mutex.
		gd.mutex.Lock()
		select {
		case <-gd.stopChan:
		default:
			close(gd.stopChan)
		}
		gd.mutex.Unlock()

		// Only the last instance stops the shared task; gdLifecycleMu keeps a new one from
		// registering in between.
		gdLifecycleMu.Lock()
		defer gdLifecycleMu.Unlock()

		gdInstances.Lock()
		delete(gdInstances.set, gd)
		lastInstance := len(gdInstances.set) == 0
		gdInstances.Unlock()

		if lastInstance {
			if gd.beforeSharedTaskStop != nil {
				gd.beforeSharedTaskStop()
			}
			// Stop by name: a sibling may have created the task while this instance's
			// healthCheckTask is still nil.
			_ = GetResourceManager().StopBackgroundTask("graceful-degradation-health-check")
		}

		gd.logger.Debug("GracefulDegradation shut down successfully")
	})
}

// IsAvailable implements ErrorRecoveryMechanism.
func (gd *GracefulDegradation) IsAvailable() bool {
	return true
}

// GetMetrics returns degradation metrics.
func (gd *GracefulDegradation) GetMetrics() map[string]interface{} {
	gd.mutex.RLock()
	degradedCount := len(gd.degradedServices)

	degradedServices := make([]string, 0, degradedCount)
	for service := range gd.degradedServices {
		degradedServices = append(degradedServices, service)
	}

	fallbackCount := len(gd.fallbacks)
	healthCheckCount := len(gd.healthChecks)
	gd.mutex.RUnlock()

	metrics := gd.GetBaseMetrics()

	metrics["degraded_services_count"] = degradedCount
	metrics["degraded_services"] = degradedServices
	metrics["registered_fallbacks_count"] = fallbackCount
	metrics["registered_health_checks_count"] = healthCheckCount
	metrics["health_check_interval_seconds"] = gd.config.HealthCheckInterval.Seconds()
	metrics["recovery_timeout_seconds"] = gd.config.RecoveryTimeout.Seconds()
	metrics["fallbacks_enabled"] = gd.config.EnableFallbacks

	return metrics
}

// ErrorRecoveryManager combines breakers, retry and degradation.
type ErrorRecoveryManager struct {
	circuitBreakers     map[string]*CircuitBreaker
	retryExecutor       *RetryExecutor
	gracefulDegradation *GracefulDegradation
	logger              *Logger
	mutex               sync.RWMutex
}

// NewErrorRecoveryManager creates a manager. Callers must Close it.
func NewErrorRecoveryManager(logger *Logger) *ErrorRecoveryManager {
	return &ErrorRecoveryManager{
		circuitBreakers:     make(map[string]*CircuitBreaker),
		retryExecutor:       NewRetryExecutor(DefaultRetryConfig(), logger),
		gracefulDegradation: NewGracefulDegradation(DefaultGracefulDegradationConfig(), logger),
		logger:              logger,
	}
}

// Close closes the GracefulDegradation, else it stays in gdInstances. Nil-safe and
// repeatable.
func (erm *ErrorRecoveryManager) Close() {
	if erm == nil {
		return
	}
	if erm.gracefulDegradation != nil {
		erm.gracefulDegradation.Close()
	}
}

// GetCircuitBreaker returns the breaker of a service, creating it.
func (erm *ErrorRecoveryManager) GetCircuitBreaker(serviceName string) *CircuitBreaker {
	erm.mutex.Lock()
	defer erm.mutex.Unlock()

	if cb, exists := erm.circuitBreakers[serviceName]; exists {
		return cb
	}

	cb := NewCircuitBreaker(DefaultCircuitBreakerConfig(), erm.logger)
	erm.circuitBreakers[serviceName] = cb
	return cb
}

// ExecuteWithRecovery runs fn with a breaker and retries.
func (erm *ErrorRecoveryManager) ExecuteWithRecovery(ctx context.Context, serviceName string, fn func() error) error {
	cb := erm.GetCircuitBreaker(serviceName)

	// Retry inside, breaker outside: one logical call is one circuit failure.
	return cb.ExecuteWithContext(ctx, func() error {
		return erm.retryExecutor.Execute(ctx, fn)
	})
}

// GetRecoveryMetrics returns all metrics.
func (erm *ErrorRecoveryManager) GetRecoveryMetrics() map[string]interface{} {
	erm.mutex.RLock()
	defer erm.mutex.RUnlock()

	metrics := make(map[string]interface{})

	cbMetrics := make(map[string]interface{})
	for name, cb := range erm.circuitBreakers {
		cbMetrics[name] = cb.GetMetrics()
	}
	metrics["circuit_breakers"] = cbMetrics

	metrics["degraded_services"] = erm.gracefulDegradation.GetDegradedServices()

	return metrics
}

// contains reports a case-sensitive substring.
func contains(s, substr string) bool {
	return len(s) >= len(substr) &&
		(s == substr ||
			(len(s) > len(substr) &&
				(s[:len(substr)] == substr ||
					s[len(s)-len(substr):] == substr ||
					containsSubstring(s, substr))))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// isTraefikDefaultCertError detects the default Traefik certificate (a DNS name
// ending in "traefik.default") served during cold start (issue #90).
func isTraefikDefaultCertError(err error) bool {
	if err == nil {
		return false
	}

	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		if hostnameErr.Certificate != nil {
			for _, name := range hostnameErr.Certificate.DNSNames {
				if strings.HasSuffix(name, "traefik.default") {
					return true
				}
			}
		}
	}

	return false
}

// isEOFError reports an EOF, common while endpoints start.
func isEOFError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, io.EOF) {
		return true
	}

	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	errStr := err.Error()
	return strings.Contains(errStr, "EOF") || strings.Contains(errStr, "unexpected EOF")
}

// isCertificateError reports TLS certificate errors, often transient at startup.
func isCertificateError(err error) bool {
	if err == nil {
		return false
	}

	var certInvalidErr x509.CertificateInvalidError
	var hostnameErr x509.HostnameError
	var unknownAuthErr x509.UnknownAuthorityError

	if errors.As(err, &certInvalidErr) ||
		errors.As(err, &hostnameErr) ||
		errors.As(err, &unknownAuthErr) {
		return true
	}

	errStr := strings.ToLower(err.Error())
	certPatterns := []string{
		"certificate",
		"x509",
		"tls",
		"ssl",
	}

	for _, pattern := range certPatterns {
		if strings.Contains(errStr, pattern) {
			return true
		}
	}

	return false
}
