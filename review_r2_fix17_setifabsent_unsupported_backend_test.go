package traefikoidc

// A backend without SetNX must make SetIfAbsent return an error, not claim in the local map: two
// replicas would both accept the jti. The caller then falls back to its mutex-guarded Get and Set.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noSetNXBackend deliberately lacks SetNX.
type noSetNXBackend struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newNoSetNXBackend() *noSetNXBackend {
	return &noSetNXBackend{data: make(map[string][]byte)}
}

func (b *noSetNXBackend) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data[key] = value
	return nil
}

func (b *noSetNXBackend) Get(_ context.Context, key string) ([]byte, time.Duration, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.data[key]
	if !ok {
		return nil, 0, false, nil
	}
	return v, time.Minute, true, nil
}

func (b *noSetNXBackend) Delete(_ context.Context, key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.data[key]
	delete(b.data, key)
	return ok, nil
}

func (b *noSetNXBackend) Exists(_ context.Context, key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.data[key]
	return ok, nil
}

func (b *noSetNXBackend) Clear(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = make(map[string][]byte)
	return nil
}

func (b *noSetNXBackend) GetStats() map[string]interface{} { return nil }
func (b *noSetNXBackend) Close() error                     { return nil }
func (b *noSetNXBackend) Ping(_ context.Context) error     { return nil }

var _ backends.CacheBackend = (*noSetNXBackend)(nil)

// Two replicas on noSetNXBackend both get an error.
func TestFIX17R2_UniversalCacheSetIfAbsent_UnsupportedBackend_ReportsErrorNotSilentLocalClaim(t *testing.T) {
	backend := newNoSetNXBackend()

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, backend)
	defer func() { _ = replicaA.Close() }()

	replicaB := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, backend)
	defer func() { _ = replicaB.Close() }()

	claimedA, errA := replicaA.SetIfAbsent("unsupported-backend-key", "a", time.Minute)
	assert.False(t, claimedA, "SetIfAbsent must not silently claim locally when the backend lacks SetNX")
	require.Error(t, errA, "SetIfAbsent must report an error when the backend lacks SetNX, so callers know to use their own shared fallback")

	claimedB, errB := replicaB.SetIfAbsent("unsupported-backend-key", "b", time.Minute)
	assert.False(t, claimedB, "SetIfAbsent must not silently claim locally when the backend lacks SetNX")
	require.Error(t, errB)

	assert.Equal(t, errA, errB, "the unsupported-backend error must be a stable sentinel, not a one-off wrapped error")
}
