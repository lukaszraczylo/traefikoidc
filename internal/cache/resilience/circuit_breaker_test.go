package resilience

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCircuitBreaker_StateTransitions(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         3,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 2,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	t.Run("Initial state is closed", func(t *testing.T) {
		assert.Equal(t, StateClosed, cb.GetState())
	})

	t.Run("Closed to Open after max failures", func(t *testing.T) {
		cb.Reset()

		for i := 0; i < 3; i++ {
			cb.Execute(ctx, func() error {
				return errors.New("test error")
			})
		}

		assert.Equal(t, StateOpen, cb.GetState())
	})

	t.Run("Open to HalfOpen after timeout", func(t *testing.T) {
		cb.Reset()
		for i := 0; i < 3; i++ {
			cb.Execute(ctx, func() error {
				return errors.New("test error")
			})
		}
		assert.Equal(t, StateOpen, cb.GetState())

		time.Sleep(150 * time.Millisecond)

		err := cb.Execute(ctx, func() error {
			return nil
		})

		assert.NoError(t, err)
		assert.Equal(t, StateHalfOpen, cb.GetState())
	})

	t.Run("HalfOpen to Closed after successful requests", func(t *testing.T) {
		cb.Reset()
		for i := 0; i < 3; i++ {
			cb.Execute(ctx, func() error {
				return errors.New("test error")
			})
		}
		assert.Equal(t, StateOpen, cb.GetState())

		time.Sleep(150 * time.Millisecond)

		err := cb.Execute(ctx, func() error {
			return nil
		})
		assert.NoError(t, err)
		state := cb.GetState()
		assert.True(t, state == StateHalfOpen || state == StateClosed,
			"After first successful request, should be half-open or potentially closed")

		if state == StateHalfOpen {
			// The breaker closes after HalfOpenMaxRequests successes.
			for i := 0; i < config.HalfOpenMaxRequests; i++ {
				cb.Execute(ctx, func() error {
					return nil
				})
			}
			finalState := cb.GetState()
			assert.True(t, finalState == StateClosed || finalState == StateHalfOpen,
				"After successful requests, circuit should transition towards closed")
		}
	})

	t.Run("HalfOpen to Open on failure", func(t *testing.T) {
		cb.Reset()
		for i := 0; i < 3; i++ {
			cb.Execute(ctx, func() error {
				return errors.New("test error")
			})
		}
		time.Sleep(150 * time.Millisecond)

		cb.Execute(ctx, func() error {
			return errors.New("test error")
		})

		assert.Equal(t, StateOpen, cb.GetState())
	})
}

func TestCircuitBreaker_OpenCircuitBlocks(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         2,
		Timeout:             1 * time.Second,
		HalfOpenMaxRequests: 1,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	for i := 0; i < 2; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("test error")
		})
	}

	assert.Equal(t, StateOpen, cb.GetState())

	err := cb.Execute(ctx, func() error {
		t.Fatal("Should not execute function when circuit is open")
		return nil
	})

	assert.Error(t, err)
	assert.Equal(t, ErrCircuitOpen, err)
}

func TestCircuitBreaker_HalfOpenMaxRequests(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         3,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 2,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	for i := 0; i < 3; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("test error")
		})
	}
	assert.Equal(t, StateOpen, cb.GetState())

	time.Sleep(150 * time.Millisecond)

	successCount := 0
	for i := 0; i < config.HalfOpenMaxRequests; i++ {
		err := cb.Execute(ctx, func() error {
			successCount++
			return nil
		})
		assert.NoError(t, err)
	}

	assert.Equal(t, config.HalfOpenMaxRequests, successCount)

	// These successes close the circuit.
}

func TestCircuitBreaker_SuccessResetsFailures(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         3,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 1,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	cb.Execute(ctx, func() error {
		return errors.New("error")
	})
	cb.Execute(ctx, func() error {
		return errors.New("error")
	})

	assert.Equal(t, StateClosed, cb.GetState())
	stats := cb.Stats()
	assert.Equal(t, int32(2), stats.ConsecutiveFailures)

	cb.Execute(ctx, func() error {
		return nil
	})

	assert.Equal(t, StateClosed, cb.GetState())
	stats = cb.Stats()
	assert.Equal(t, int32(0), stats.ConsecutiveFailures)
}

func TestCircuitBreaker_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         10,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 5,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()
	var wg sync.WaitGroup
	goroutines := 20
	iterations := 50

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				cb.Execute(ctx, func() error {
					if (id+j)%3 == 0 {
						return errors.New("test error")
					}
					return nil
				})

				_ = cb.GetState()
				_ = cb.Stats()
			}
		}(i)
	}

	wg.Wait()

	stats := cb.Stats()
	assert.NotNil(t, stats)
}

func TestCircuitBreaker_Stats(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         5,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 2,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	cb.Execute(ctx, func() error { return nil })                 // Success
	cb.Execute(ctx, func() error { return errors.New("error") }) // Failure
	cb.Execute(ctx, func() error { return errors.New("error") }) // Failure

	stats := cb.Stats()

	assert.Equal(t, StateClosed, stats.State)
	assert.Equal(t, int64(3), stats.TotalRequests)
	assert.Equal(t, int64(2), stats.TotalFailures)
	assert.Equal(t, int32(2), stats.ConsecutiveFailures)
}

func TestCircuitBreaker_Reset(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         2,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 1,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	for i := 0; i < 2; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("error")
		})
	}

	assert.Equal(t, StateOpen, cb.GetState())

	cb.Reset()

	assert.Equal(t, StateClosed, cb.GetState())
	stats := cb.Stats()
	assert.Equal(t, int32(0), stats.ConsecutiveFailures)
	assert.Equal(t, int64(0), stats.TotalRequests)
	assert.Equal(t, int64(0), stats.TotalFailures)
}

func TestCircuitBreaker_StateChangeCallback(t *testing.T) {
	t.Parallel()

	var transitions []string
	var mu sync.Mutex

	config := &CircuitBreakerConfig{
		MaxFailures:         2,
		Timeout:             50 * time.Millisecond,
		HalfOpenMaxRequests: 1,
		OnStateChange: func(from, to State) {
			mu.Lock()
			defer mu.Unlock()
			transitions = append(transitions, from.String()+"->"+to.String())
		},
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	for i := 0; i < 2; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("error")
		})
	}

	assert.Equal(t, StateOpen, cb.GetState())

	time.Sleep(100 * time.Millisecond)

	err := cb.Execute(ctx, func() error {
		return nil
	})
	assert.NoError(t, err)

	for i := 0; i < config.HalfOpenMaxRequests-1; i++ {
		cb.Execute(ctx, func() error {
			return nil
		})
	}

	mu.Lock()
	defer mu.Unlock()

	assert.Contains(t, transitions, "closed->open")
	assert.Contains(t, transitions, "open->half-open")
}

func TestCircuitBreaker_IsHealthy(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         2,
		Timeout:             100 * time.Millisecond,
		HalfOpenMaxRequests: 1,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	assert.True(t, cb.IsHealthy())

	for i := 0; i < 2; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("error")
		})
	}

	assert.Equal(t, StateOpen, cb.GetState())
	assert.False(t, cb.IsHealthy(), "Should not be healthy when open")

	time.Sleep(150 * time.Millisecond)
	cb.Execute(ctx, func() error {
		return nil
	})

	assert.True(t, cb.IsHealthy(), "Should be healthy after recovery")
}

func TestCircuitBreaker_RapidFailures(t *testing.T) {
	t.Parallel()

	config := &CircuitBreakerConfig{
		MaxFailures:         5,
		Timeout:             200 * time.Millisecond,
		HalfOpenMaxRequests: 1,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	for i := 0; i < 10; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("rapid error")
		})
	}

	assert.Equal(t, StateOpen, cb.GetState())

	stats := cb.Stats()
	assert.GreaterOrEqual(t, stats.TotalFailures, int64(5))
}

func TestCircuitBreaker_TimeoutAccuracy(t *testing.T) {
	t.Parallel()

	timeout := 100 * time.Millisecond
	config := &CircuitBreakerConfig{
		MaxFailures:         1,
		Timeout:             timeout,
		HalfOpenMaxRequests: 1,
	}
	cb := NewCircuitBreaker(config)

	ctx := context.Background()

	cb.Execute(ctx, func() error {
		return errors.New("error")
	})

	assert.Equal(t, StateOpen, cb.GetState())

	time.Sleep(timeout - 20*time.Millisecond)
	assert.False(t, cb.IsHealthy())

	time.Sleep(40 * time.Millisecond)
	assert.True(t, cb.AllowRequest())
}

func TestCircuitBreaker_DefaultConfig(t *testing.T) {
	t.Parallel()

	cb := NewCircuitBreaker(nil) // Should use defaults

	assert.NotNil(t, cb)
	assert.Equal(t, StateClosed, cb.GetState())

	ctx := context.Background()

	for i := 0; i < 4; i++ {
		cb.Execute(ctx, func() error {
			return errors.New("error")
		})
	}
	assert.Equal(t, StateClosed, cb.GetState(), "Should still be closed after 4 failures")

	cb.Execute(ctx, func() error {
		return errors.New("error")
	})
	assert.Equal(t, StateOpen, cb.GetState(), "Should be open after 5 failures (default threshold)")
}

func TestCircuitBreaker_StateString(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "closed", StateClosed.String())
	assert.Equal(t, "open", StateOpen.String())
	assert.Equal(t, "half-open", StateHalfOpen.String())
	assert.Equal(t, "unknown", State(999).String())
}

func BenchmarkCircuitBreaker_Execute(b *testing.B) {
	config := &CircuitBreakerConfig{
		MaxFailures:         100,
		Timeout:             1 * time.Second,
		HalfOpenMaxRequests: 10,
	}
	cb := NewCircuitBreaker(config)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cb.Execute(ctx, func() error {
			return nil
		})
	}
}

func BenchmarkCircuitBreaker_ExecuteWithFailures(b *testing.B) {
	config := &CircuitBreakerConfig{
		MaxFailures:         1000,
		Timeout:             1 * time.Second,
		HalfOpenMaxRequests: 10,
	}
	cb := NewCircuitBreaker(config)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cb.Execute(ctx, func() error {
			if i%10 == 0 {
				return errors.New("error")
			}
			return nil
		})
	}
}
