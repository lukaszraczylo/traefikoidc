package backends

import (
	"context"
	"net"
	"testing"
	"time"
)

// A panic in the operation must still return the connection to the pool.
func TestExecuteWithRetry_ReturnsConnOnPanic(t *testing.T) {
	pool, err := NewConnectionPool(&PoolConfig{MaxConnections: 1, ConnectTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewConnectionPool: %v", err)
	}

	// A seeded pipe connection: Get needs no Redis server.
	pc, sw := net.Pipe()
	defer sw.Close()
	rc := &RedisConn{conn: pc, readTimeout: time.Second, writeTimeout: time.Second}
	pool.Put(rc)

	if got := len(pool.connections); got != 1 {
		t.Fatalf("setup: expected one seeded connection, got %d", got)
	}

	r := &RedisBackend{pool: pool}

	func() {
		defer func() {
			if v := recover(); v == nil {
				t.Fatalf("expected operation to panic")
			}
		}()
		_ = r.executeWithRetry(context.Background(), func(c *RedisConn) error {
			panic("boom")
		})
	}()

	if got := len(pool.connections); got != 1 {
		t.Fatalf("expected connection returned to pool after operation panic, got %d", got)
	}
}
