package backends

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthMonitor_BasicOperation(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 5,
		ConnectTimeout: 5 * time.Second,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	hmConfig := &HealthMonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		Timeout:            1 * time.Second,
		UnhealthyThreshold: 2,
	}

	hm := NewHealthMonitor(pool, hmConfig)
	require.NotNil(t, hm)

	assert.True(t, hm.IsHealthy())

	hm.Start()
	defer hm.Stop()

	time.Sleep(500 * time.Millisecond)

	assert.True(t, hm.IsHealthy())

	stats := hm.GetStats()
	require.NotNil(t, stats)
	assert.True(t, stats["healthy"].(bool))
	assert.Greater(t, stats["total_checks"].(int64), int64(0))
	assert.Equal(t, int64(0), stats["consecutive_failures"].(int64))
}

func TestHealthMonitor_HealthyToUnhealthy(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 5,
		ConnectTimeout: 100 * time.Millisecond,
		ReadTimeout:    100 * time.Millisecond,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	var healthChangedCalled atomic.Bool
	hmConfig := &HealthMonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		Timeout:            100 * time.Millisecond,
		UnhealthyThreshold: 2,
		OnHealthChange: func(healthy bool) {
			if !healthy {
				healthChangedCalled.Store(true)
			}
		},
	}

	hm := NewHealthMonitor(pool, hmConfig)
	hm.Start()
	defer hm.Stop()

	assert.True(t, hm.IsHealthy())

	mr.SetError("ERR server is down")

	// Wait for health checks to detect failure (2 failures * 50ms + buffer)
	time.Sleep(350 * time.Millisecond)

	assert.False(t, hm.IsHealthy(), "Health monitor should detect server failure")
	assert.True(t, healthChangedCalled.Load(), "OnHealthChange callback should be called")

	stats := hm.GetStats()
	assert.False(t, stats["healthy"].(bool))
	assert.GreaterOrEqual(t, stats["consecutive_failures"].(int64), int64(2))
	assert.Greater(t, stats["total_failures"].(int64), int64(0))
}

func TestHealthMonitor_UnhealthyToHealthy(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 5,
		ConnectTimeout: 100 * time.Millisecond,
		ReadTimeout:    100 * time.Millisecond,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	var recoveryDetected atomic.Bool
	hmConfig := &HealthMonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		Timeout:            100 * time.Millisecond,
		UnhealthyThreshold: 2,
		OnHealthChange: func(healthy bool) {
			if healthy {
				recoveryDetected.Store(true)
			}
		},
	}

	hm := NewHealthMonitor(pool, hmConfig)
	hm.Start()
	defer hm.Stop()

	assert.True(t, hm.IsHealthy())

	mr.SetError("ERR server is down")

	time.Sleep(350 * time.Millisecond)

	assert.False(t, hm.IsHealthy(), "Should detect server failure")

	mr.ClearError()

	time.Sleep(350 * time.Millisecond)

	assert.True(t, hm.IsHealthy(), "Should recover after server restart")
	assert.True(t, recoveryDetected.Load(), "Recovery callback should be called")

	stats := hm.GetStats()
	assert.True(t, stats["healthy"].(bool))
	assert.Equal(t, int64(0), stats["consecutive_failures"].(int64))
}

func TestHealthMonitor_StartStop(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 5,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	hm := NewHealthMonitor(pool, DefaultHealthMonitorConfig())

	hm.Start()
	assert.True(t, hm.running.Load())

	hm.Start()
	assert.True(t, hm.running.Load())

	hm.Stop()
	assert.False(t, hm.running.Load())

	hm.Stop()
	assert.False(t, hm.running.Load())
}

func TestHealthMonitor_MultipleMonitors(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 10,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	hm1 := NewHealthMonitor(pool, &HealthMonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		Timeout:            1 * time.Second,
		UnhealthyThreshold: 2,
	})

	hm2 := NewHealthMonitor(pool, &HealthMonitorConfig{
		CheckInterval:      150 * time.Millisecond,
		Timeout:            1 * time.Second,
		UnhealthyThreshold: 3,
	})

	hm1.Start()
	hm2.Start()

	time.Sleep(200 * time.Millisecond)
	assert.True(t, hm1.IsHealthy())
	assert.True(t, hm2.IsHealthy())

	hm1.Stop()
	hm2.Stop()

	assert.False(t, hm1.running.Load())
	assert.False(t, hm2.running.Load())
}

func TestHealthMonitor_StatsAccuracy(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 5,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	hm := NewHealthMonitor(pool, &HealthMonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		Timeout:            1 * time.Second,
		UnhealthyThreshold: 2,
	})

	hm.Start()
	defer hm.Stop()

	time.Sleep(550 * time.Millisecond)

	stats := hm.GetStats()

	totalChecks := stats["total_checks"].(int64)
	assert.GreaterOrEqual(t, totalChecks, int64(4))

	assert.Equal(t, int64(0), stats["total_failures"].(int64))
	assert.Equal(t, int64(0), stats["consecutive_failures"].(int64))

	// Last check time should be recent (within check interval + buffer)
	// Use 2s tolerance to account for CI runner load and timing variance
	lastCheck := stats["last_check"].(time.Time)
	assert.WithinDuration(t, time.Now(), lastCheck, 2*time.Second)
}

func TestHealthMonitor_DefaultConfig(t *testing.T) {
	config := DefaultHealthMonitorConfig()

	assert.Equal(t, 5*time.Second, config.CheckInterval)
	assert.Equal(t, 3*time.Second, config.Timeout)
	assert.Equal(t, 3, config.UnhealthyThreshold)
	assert.Nil(t, config.OnHealthChange)
}

func TestHealthMonitor_PoolExhaustion(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: 1, // Very small pool
		ConnectTimeout: 100 * time.Millisecond,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	hm := NewHealthMonitor(pool, &HealthMonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		Timeout:            50 * time.Millisecond, // Short timeout
		UnhealthyThreshold: 2,
	})

	hm.Start()
	defer hm.Stop()

	// Get the only connection, blocking health checks
	ctx := context.Background()
	conn, err := pool.Get(ctx)
	require.NoError(t, err)

	time.Sleep(350 * time.Millisecond)

	stats := hm.GetStats()
	t.Logf("Stats with blocked pool: %+v", stats)

	pool.Put(conn)

	time.Sleep(300 * time.Millisecond)

	assert.True(t, hm.IsHealthy())
}

func TestConnectionPool_WithHealthChecks(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:           mr.GetAddr(),
		MaxConnections:    5,
		ConnectTimeout:    5 * time.Second,
		EnableHealthCheck: true,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	ctx := context.Background()

	conn, err := pool.Get(ctx)
	require.NoError(t, err)
	require.NotNil(t, conn)

	assert.True(t, pool.isConnectionHealthy(conn))

	resp, err := conn.Do("PING")
	require.NoError(t, err)
	assert.Equal(t, "PONG", resp)

	pool.Put(conn)

	conn2, err := pool.Get(ctx)
	require.NoError(t, err)
	require.NotNil(t, conn2)

	pool.Put(conn2)
}

func TestConnectionPool_StaleConnectionRemoval(t *testing.T) {
	mr := NewMiniredisServer(t)

	config := &PoolConfig{
		Address:           mr.GetAddr(),
		MaxConnections:    3,
		ConnectTimeout:    5 * time.Second,
		EnableHealthCheck: true,
	}

	pool, err := NewConnectionPool(config)
	require.NoError(t, err)
	defer pool.Close()

	ctx := context.Background()

	conn, err := pool.Get(ctx)
	require.NoError(t, err)
	pool.Put(conn)

	initialTotal := pool.totalConns.Load()

	conn.Close()

	conn2, err := pool.Get(ctx)
	require.NoError(t, err)
	require.NotNil(t, conn2)

	assert.True(t, pool.isConnectionHealthy(conn2))

	pool.Put(conn2)

	finalTotal := pool.totalConns.Load()
	assert.LessOrEqual(t, finalTotal, initialTotal+1)
}
