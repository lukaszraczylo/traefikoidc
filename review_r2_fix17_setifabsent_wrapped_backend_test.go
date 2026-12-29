package traefikoidc

// SetIfAbsent must reach Redis through CircuitBreakerBackend and HealthCheckBackend wrappers, or
// each replica claims locally.

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/resilience"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// twoReplicaSetIfAbsentWinner asserts that exactly one of two replicas claims the key and that the
// write reached Redis.
func twoReplicaSetIfAbsentWinner(t *testing.T, wrap func(backends.CacheBackend) backends.CacheBackend) {
	t.Helper()

	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	raw, err := backends.NewRedisBackend(backends.DefaultRedisConfig(mr.Addr()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })

	shared := wrap(raw)

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, shared)
	defer func() { _ = replicaA.Close() }()

	replicaB := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, shared)
	defer func() { _ = replicaB.Close() }()

	claimedA, errA := replicaA.SetIfAbsent("wrapped-jti", "replica-a", time.Minute)
	require.NoError(t, errA)
	claimedB, errB := replicaB.SetIfAbsent("wrapped-jti", "replica-b", time.Minute)
	require.NoError(t, errB)

	assert.True(t, claimedA, "the first replica to call SetIfAbsent must claim the key")
	assert.False(t, claimedB, "a second replica sharing the same wrapped Redis backend must NOT also claim the key")

	keys := mr.Keys()
	assert.NotEmpty(t, keys, "SetIfAbsent's claim must be written to the shared Redis backend, not kept process-local")
}

// Circuit breaker wrapper.
func TestFIX17R2_UniversalCacheSetIfAbsent_CircuitBreakerWrappedRedis_CrossReplica(t *testing.T) {
	twoReplicaSetIfAbsentWinner(t, func(b backends.CacheBackend) backends.CacheBackend {
		return resilience.NewCircuitBreakerBackend(b, nil)
	})
}

// Health check wrapper.
func TestFIX17R2_UniversalCacheSetIfAbsent_HealthCheckWrappedRedis_CrossReplica(t *testing.T) {
	twoReplicaSetIfAbsentWinner(t, func(b backends.CacheBackend) backends.CacheBackend {
		hc := resilience.NewHealthCheckBackend(b, nil)
		t.Cleanup(func() { _ = hc.Close() })
		return hc
	})
}

// Both wrappers in initializeCachesWithRedis order: circuit breaker inside health check.
func TestFIX17R2_UniversalCacheSetIfAbsent_HealthCheckThenCircuitBreakerWrappedRedis_CrossReplica(t *testing.T) {
	twoReplicaSetIfAbsentWinner(t, func(b backends.CacheBackend) backends.CacheBackend {
		cb := resilience.NewCircuitBreakerBackend(b, nil)
		hc := resilience.NewHealthCheckBackend(cb, nil)
		t.Cleanup(func() { _ = hc.Close() })
		return hc
	})
}
