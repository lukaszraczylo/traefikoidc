package resilience

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestHealthChecker_StatusTransitions(t *testing.T) {
	t.Parallel()

	var callCount atomic.Int32
	var shouldFail atomic.Bool

	checkFunc := func(ctx context.Context) error {
		callCount.Add(1)
		if shouldFail.Load() {
			return errors.New("health check failed")
		}
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      50 * time.Millisecond,
		Timeout:            10 * time.Millisecond,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	assert.Equal(t, HealthUnknown, hc.GetStatus())

	shouldFail.Store(true)
	time.Sleep(200 * time.Millisecond)

	status := hc.GetStatus()
	assert.True(t, status == HealthUnhealthy || status == HealthDegraded)

	shouldFail.Store(false)
	time.Sleep(150 * time.Millisecond)

	finalStatus := hc.GetStatus()
	assert.True(t, finalStatus == HealthHealthy || finalStatus == HealthDegraded || finalStatus == HealthUnknown)
}

func TestHealthChecker_InitialState(t *testing.T) {
	t.Parallel()

	checkFunc := func(ctx context.Context) error {
		return nil
	}

	config := &HealthCheckConfig{
		CheckFunc: checkFunc,
	}
	hc := NewHealthChecker(config)
	assert.Equal(t, HealthUnknown, hc.GetStatus())
	assert.False(t, hc.IsHealthy())
}

func TestHealthChecker_ForceCheck(t *testing.T) {
	t.Parallel()

	var callCount atomic.Int32

	checkFunc := func(ctx context.Context) error {
		callCount.Add(1)
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      10 * time.Second, // Long interval
		Timeout:            1 * time.Second,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)

	initialCount := callCount.Load()

	hc.Check(context.Background())

	assert.Greater(t, callCount.Load(), initialCount)
}

func TestHealthChecker_StatusChangeCallback(t *testing.T) {
	t.Parallel()

	var transitions []string
	var mu sync.Mutex
	var shouldFail atomic.Bool

	checkFunc := func(ctx context.Context) error {
		if shouldFail.Load() {
			return errors.New("health check failed")
		}
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      30 * time.Millisecond,
		Timeout:            10 * time.Millisecond,
		UnhealthyThreshold: 2,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
		OnStatusChange: func(from, to HealthStatus) {
			mu.Lock()
			defer mu.Unlock()
			transitions = append(transitions, from.String()+"->"+to.String())
		},
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	shouldFail.Store(true)
	time.Sleep(100 * time.Millisecond)

	shouldFail.Store(false)
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()

	assert.NotEmpty(t, transitions)
}

func TestHealthChecker_Stats(t *testing.T) {
	t.Parallel()

	var callCount atomic.Int32

	checkFunc := func(ctx context.Context) error {
		callCount.Add(1)
		if callCount.Load()%2 == 0 {
			return errors.New("failure")
		}
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      20 * time.Millisecond,
		Timeout:            10 * time.Millisecond,
		UnhealthyThreshold: 5,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	time.Sleep(150 * time.Millisecond)

	stats := hc.Stats()

	assert.Greater(t, stats.TotalChecks, int64(0))
	assert.Greater(t, stats.TotalFailures, int64(0))
	assert.Greater(t, stats.SuccessRate, 0.0)
	assert.Less(t, stats.SuccessRate, 1.0)
}

func TestHealthChecker_Timeout(t *testing.T) {
	t.Parallel()

	checkFunc := func(ctx context.Context) error {
		select {
		case <-time.After(100 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	config := &HealthCheckConfig{
		CheckInterval:      50 * time.Millisecond,
		Timeout:            10 * time.Millisecond, // Short timeout
		UnhealthyThreshold: 2,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	time.Sleep(150 * time.Millisecond)

	status := hc.GetStatus()
	assert.NotEqual(t, HealthHealthy, status)
}

func TestHealthChecker_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	checkFunc := func(ctx context.Context) error {
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      10 * time.Millisecond,
		Timeout:            5 * time.Millisecond,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	var wg sync.WaitGroup
	goroutines := 20

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = hc.GetStatus()
				_ = hc.IsHealthy()
				_ = hc.Stats()
				hc.Check(context.Background())
			}
		}()
	}

	wg.Wait()
}

func TestHealthChecker_StopAndStart(t *testing.T) {
	t.Parallel()

	var callCount atomic.Int32

	checkFunc := func(ctx context.Context) error {
		callCount.Add(1)
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      20 * time.Millisecond,
		Timeout:            10 * time.Millisecond,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)

	hc.Start()
	time.Sleep(100 * time.Millisecond)
	count1 := callCount.Load()
	assert.Greater(t, count1, int32(0))

	hc.Stop()
	time.Sleep(100 * time.Millisecond)
	count2 := callCount.Load()

	assert.Less(t, count2-count1, int32(3))
}

func TestHealthChecker_DegradedState(t *testing.T) {
	t.Parallel()

	var callCount atomic.Int32

	checkFunc := func(ctx context.Context) error {
		count := callCount.Add(1)
		if count == 1 {
			return errors.New("single failure")
		}
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      30 * time.Millisecond,
		Timeout:            10 * time.Millisecond,
		UnhealthyThreshold: 3, // Need 3 failures for unhealthy
		HealthyThreshold:   2, // Need 2 successes for healthy
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	time.Sleep(100 * time.Millisecond)

	status := hc.GetStatus()
	assert.True(t, status != HealthUnknown, "Status should not be unknown after checks")
}

func TestHealthChecker_DefaultConfig(t *testing.T) {
	t.Parallel()

	checkFunc := func(ctx context.Context) error {
		return nil
	}

	config := &HealthCheckConfig{
		CheckFunc: checkFunc,
	}
	hc := NewHealthChecker(config)

	assert.NotNil(t, hc)
	assert.Equal(t, HealthUnknown, hc.GetStatus())

	assert.NotNil(t, hc)
}

func TestHealthChecker_StatusString(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "healthy", HealthHealthy.String())
	assert.Equal(t, "unhealthy", HealthUnhealthy.String())
	assert.Equal(t, "degraded", HealthDegraded.String())
	assert.Equal(t, "unknown", HealthStatus(999).String())
}

func TestHealthChecker_RecoveryPattern(t *testing.T) {
	t.Parallel()

	var checkNumber atomic.Int32

	checkFunc := func(ctx context.Context) error {
		n := checkNumber.Add(1)
		if n >= 3 && n <= 5 {
			return errors.New("temporary failure")
		}
		return nil
	}

	var statusLog []HealthStatus
	var mu sync.Mutex

	config := &HealthCheckConfig{
		CheckInterval:      30 * time.Millisecond,
		Timeout:            10 * time.Millisecond,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
		OnStatusChange: func(from, to HealthStatus) {
			mu.Lock()
			defer mu.Unlock()
			statusLog = append(statusLog, to)
		},
	}

	hc := NewHealthChecker(config)
	hc.Start()
	defer hc.Stop()

	time.Sleep(300 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()

	assert.NotEmpty(t, statusLog)

	finalStatus := hc.GetStatus()
	assert.True(t, finalStatus == HealthHealthy || finalStatus == HealthDegraded, "Should have recovered")
}

func BenchmarkHealthChecker_ForceCheck(b *testing.B) {
	checkFunc := func(ctx context.Context) error {
		return nil
	}

	config := &HealthCheckConfig{
		CheckInterval:      10 * time.Minute,
		Timeout:            1 * time.Second,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
		CheckFunc:          checkFunc,
	}

	hc := NewHealthChecker(config)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hc.Check(context.Background())
	}
}

func BenchmarkHealthChecker_Status(b *testing.B) {
	checkFunc := func(ctx context.Context) error {
		return nil
	}

	config := &HealthCheckConfig{
		CheckFunc: checkFunc,
	}
	hc := NewHealthChecker(config)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = hc.GetStatus()
	}
}
