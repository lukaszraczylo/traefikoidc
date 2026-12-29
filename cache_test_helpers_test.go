package traefikoidc

// Shared CacheInterface and cache-backend test doubles.

import (
	"encoding/json"
	"github.com/alicebob/miniredis/v2"
	"sync"
	"testing"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
)

// NewMemoryBackendForTest returns a Redis backend on an in-process miniredis, closed with the
// test. Callers still close the backend.
func NewMemoryBackendForTest(t *testing.T) (backends.CacheBackend, error) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		return nil, err
	}
	t.Cleanup(mr.Close)
	return backends.NewRedisBackend(backends.DefaultRedisConfig(mr.Addr()))
}

// mapCache is a minimal thread-safe CacheInterface for seeding caches in
// bearer-invalidation tests.
type mapCache struct {
	mu sync.Mutex
	m  map[string]any
}

func newMapCache() *mapCache { return &mapCache{m: map[string]any{}} }
func (c *mapCache) Set(key string, value any, ttl time.Duration) {
	c.mu.Lock()
	c.m[key] = value
	c.mu.Unlock()
}
func (c *mapCache) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}
func (c *mapCache) Delete(key string)        { c.mu.Lock(); delete(c.m, key); c.mu.Unlock() }
func (c *mapCache) SetMaxSize(size int)      {}
func (c *mapCache) Size() int                { return 0 }
func (c *mapCache) Clear()                   {}
func (c *mapCache) Cleanup()                 {}
func (c *mapCache) Close()                   {}
func (c *mapCache) GetStats() map[string]any { return nil }

// serializingCache mimics a serializing store such as Redis: Set round-trips through JSON, so Get
// returns a generic map.
type serializingCache struct {
	m map[string]interface{}
}

func (c *serializingCache) Set(key string, value any, ttl time.Duration) {
	b, _ := json.Marshal(value)
	var v interface{}
	_ = json.Unmarshal(b, &v)
	c.m[key] = v
}
func (c *serializingCache) Get(key string) (any, bool) {
	v, ok := c.m[key]
	return v, ok
}
func (c *serializingCache) Delete(key string)        { delete(c.m, key) }
func (c *serializingCache) SetMaxSize(int)           {}
func (c *serializingCache) Size() int                { return len(c.m) }
func (c *serializingCache) Clear()                   { c.m = map[string]interface{}{} }
func (c *serializingCache) Cleanup()                 {}
func (c *serializingCache) Close()                   {}
func (c *serializingCache) GetStats() map[string]any { return nil }
