package backends

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Concurrent Gets must never open more than MaxConnections sockets.
func TestConnectionPool_CapHeldUnderBurst(t *testing.T) {
	mr := NewMiniredisServer(t)

	maxConns := 3
	pool, err := NewConnectionPool(&PoolConfig{
		Address:        mr.GetAddr(),
		MaxConnections: maxConns,
		ConnectTimeout: 80 * time.Millisecond,
		ReadTimeout:    50 * time.Millisecond,
		WriteTimeout:   50 * time.Millisecond,
	})
	require.NoError(t, err)
	defer pool.Close()

	ctx := context.Background()
	const workers = 50

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, _ := pool.Get(ctx)
			if conn != nil {
				// Keep the connection held so the pool stays full.
				_ = conn
			}
		}()
	}
	wg.Wait()

	stats := pool.Stats()
	total := stats["total_connections"].(int32)
	require.LessOrEqual(t, total, int32(maxConns),
		"burst Gets must not create more than MaxConnections sockets (got %d)", total)
}
