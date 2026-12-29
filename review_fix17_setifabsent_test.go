package traefikoidc

// UniversalCache.SetIfAbsent is the atomic check-and-set behind the logout jti replay check, also
// across replicas sharing Redis.

import (
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Local only: the first call claims the key, the second returns false and keeps the value.
func TestFIX17_UniversalCacheSetIfAbsent_LocalOnlyBasicSemantics(t *testing.T) {
	cache := NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeGeneral,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	})
	defer func() { _ = cache.Close() }()

	set, err := cache.SetIfAbsent("k", "first", time.Minute)
	require.NoError(t, err)
	assert.True(t, set, "first SetIfAbsent on an absent key must claim it")

	set, err = cache.SetIfAbsent("k", "second", time.Minute)
	require.NoError(t, err)
	assert.False(t, set, "second SetIfAbsent on an already-claimed key must not claim it")

	value, found := cache.Get("k")
	require.True(t, found)
	assert.Equal(t, "first", value, "the losing SetIfAbsent must not overwrite the winner's value")
}

// Local only: check and insert are one c.mu critical section, so one concurrent caller wins.
func TestFIX17_UniversalCacheSetIfAbsent_LocalOnlyConcurrentExactlyOneWinner(t *testing.T) {
	cache := NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeGeneral,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	})
	defer func() { _ = cache.Close() }()

	const n = 20
	var wg sync.WaitGroup
	results := make([]bool, n)
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = cache.SetIfAbsent("concurrent-key", i, time.Minute)
		}(i)
	}
	wg.Wait()

	wins := 0
	for i := 0; i < n; i++ {
		require.NoError(t, errs[i])
		if results[i] {
			wins++
		}
	}
	assert.Equal(t, 1, wins, "exactly one of %d concurrent SetIfAbsent calls on the same key must win", n)
}

// With Redis, exactly one of the racing callers wins, through SetNX.
func TestFIX17_UniversalCacheSetIfAbsent_RedisBackendConcurrentExactlyOneWinner(t *testing.T) {
	backend, err := NewMemoryBackendForTest(t)
	require.NoError(t, err)
	defer func() { _ = backend.Close() }()

	cache := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, backend)
	defer func() { _ = cache.Close() }()

	const n = 20
	var wg sync.WaitGroup
	results := make([]bool, n)
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = cache.SetIfAbsent("redis-concurrent-key", "claimant", time.Minute)
		}(i)
	}
	wg.Wait()

	wins := 0
	for i := 0; i < n; i++ {
		require.NoError(t, errs[i])
		if results[i] {
			wins++
		}
	}
	assert.Equal(t, 1, wins, "exactly one of %d concurrent Redis-backed SetIfAbsent calls on the same key must win", n)
}

// Two cache instances (replicas) share one Redis: the second claim is rejected and the key exists
// in Redis. A single instance would pass on c.mu alone.
func TestFIX17R2_UniversalCacheSetIfAbsent_TwoReplicasShareRawRedisBackend_ExactlyOneWinner(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	backend, err := backends.NewRedisBackend(backends.DefaultRedisConfig(mr.Addr()))
	require.NoError(t, err)
	defer func() { _ = backend.Close() }()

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

	claimedA, errA := replicaA.SetIfAbsent("two-replica-raw-redis-key", "replica-a", time.Minute)
	require.NoError(t, errA)
	claimedB, errB := replicaB.SetIfAbsent("two-replica-raw-redis-key", "replica-b", time.Minute)
	require.NoError(t, errB)

	assert.True(t, claimedA, "the first replica must claim the key")
	assert.False(t, claimedB, "a second replica sharing the same raw Redis backend must not also claim the key")
	assert.NotEmpty(t, mr.Keys(), "the winning claim must be written to the shared Redis backend, not kept process-local")
}

// CacheInterfaceWrapper, the type behind sessionInvalidationCache, must satisfy
// AtomicSetIfAbsentCache.
func TestFIX17_CacheInterfaceWrapperSetIfAbsent_SatisfiesOptionalInterface(t *testing.T) {
	wrapper := &CacheInterfaceWrapper{cache: NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	})}
	defer wrapper.Close()

	atomicCache, ok := CacheInterface(wrapper).(AtomicSetIfAbsentCache)
	require.True(t, ok, "CacheInterfaceWrapper must satisfy AtomicSetIfAbsentCache")

	set, err := atomicCache.SetIfAbsent("k", "v1", time.Minute)
	require.NoError(t, err)
	assert.True(t, set)

	set, err = atomicCache.SetIfAbsent("k", "v2", time.Minute)
	require.NoError(t, err)
	assert.False(t, set)
}
