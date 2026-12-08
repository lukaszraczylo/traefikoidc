package traefikoidc

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testIdleGrace = 30 * time.Millisecond

// isolateCacheLeases gives the test empty registries and a short idle grace.
func isolateCacheLeases(t *testing.T) {
	t.Helper()
	ResetUniversalCacheManagerForTesting()
	prev := cacheManagerIdleGrace
	cacheManagerIdleGrace = testIdleGrace
	t.Cleanup(func() {
		cacheManagerIdleGrace = prev
		ResetUniversalCacheManagerForTesting()
	})
}

func managerClosed(cm *CacheManager) bool {
	return cm.manager.ctx.Err() != nil
}

func registered(cm *CacheManager) bool {
	cacheManagerRegistryMu.Lock()
	defer cacheManagerRegistryMu.Unlock()
	for _, m := range cacheManagerRegistry {
		if m == cm {
			return true
		}
	}
	return false
}

// pastGrace waits long enough for any pending idle close to have run.
func pastGrace() { time.Sleep(4 * testIdleGrace) }

func TestCacheManagerLease_ClosesAfterLastRelease(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	a, releaseA := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	b, releaseB := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	require.Same(t, a, b)

	releaseA()
	pastGrace()
	assert.False(t, managerClosed(a), "a manager with a remaining reference must stay open")
	assert.True(t, registered(a))

	releaseB()
	assert.False(t, managerClosed(a), "the close must wait for the grace period")
	pastGrace()
	assert.True(t, managerClosed(a), "the last release must close the manager after the grace period")
	assert.False(t, registered(a), "a closed manager must leave the registry")

	c, releaseC := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	t.Cleanup(releaseC)
	assert.NotSame(t, a, c, "a later instance must get a fresh manager, not the closed one")
	assert.False(t, managerClosed(c))
}

func TestCacheManagerLease_ReacquireWithinGraceKeepsManager(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	old, releaseOld := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	releaseOld() // the old instance closes first on a reload
	reloaded, releaseNew := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	t.Cleanup(releaseNew)

	pastGrace()
	assert.Same(t, old, reloaded)
	assert.False(t, managerClosed(reloaded), "a reload inside the grace period must keep the manager")
}

func TestCacheManagerLease_ReleaseIsIdempotent(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	a, releaseA := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	_, releaseB := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	t.Cleanup(releaseB)

	releaseA()
	releaseA()
	pastGrace()
	assert.False(t, managerClosed(a), "a repeated release must not drop another instance's reference")
}

func TestCacheManagerLease_MemoryManagerNeverCloses(t *testing.T) {
	isolateCacheLeases(t)

	cm, release := acquireCacheManager(&Config{LogLevel: "error"})
	release()
	pastGrace()
	assert.False(t, managerClosed(cm), "the in-memory manager has holders outside plugin instances")
	assert.Same(t, cm, GetGlobalCacheManager(nil))
}

func TestCacheManagerLease_DrainCancelsPendingClose(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	a, release := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	release()
	ResetUniversalCacheManagerForTesting()
	b, releaseB := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	t.Cleanup(releaseB)

	pastGrace()
	assert.True(t, managerClosed(a))
	assert.False(t, managerClosed(b), "a stale timer must not close the manager built after a drain")
}

func TestCacheManagerLease_InstanceCloseReleases(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	cfg := r134ValidConfig()
	cfg.LogLevel = "error"
	cfg.Redis = newIsolationRedisConfig(mr.Addr()).Redis
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	inst, err := NewWithContext(ctx, cfg, http.NotFoundHandler(), "lease-test")
	require.NoError(t, err)
	cm := inst.cacheManager

	pastGrace()
	require.False(t, managerClosed(cm), "a live instance must keep its manager open")

	cancel() // what Traefik does to the previous instances on a reload
	require.Eventually(t, func() bool { return managerClosed(cm) }, 5*time.Second, 10*time.Millisecond,
		"the manager must close once the instance's context is canceled and the grace period passes")
}

// Closing a manager must never delete data in a shared Redis: replicas and
// other managers on the same prefix still read it.
func TestCacheManagerClose_KeepsSharedRedisData(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	cfg := newIsolationRedisConfig(mr.Addr())
	a, releaseA := acquireCacheManager(cfg)
	a.GetSharedTokenBlacklist().Set("revoked-token", true, time.Hour)
	a.GetSharedSessionInvalidationCache().Set("sid:logged-out", true, time.Hour)
	before := mr.Keys()
	require.NotEmpty(t, before, "the writes must reach Redis")

	// A reload changes a pool setting: same server and prefix, new manager.
	tuned := newIsolationRedisConfig(mr.Addr())
	tuned.Redis.PoolSize = cfg.Redis.PoolSize + 3
	b, releaseB := acquireCacheManager(tuned)
	t.Cleanup(releaseB)
	require.NotSame(t, a, b)

	releaseA()
	require.Eventually(t, func() bool { return managerClosed(a) }, 5*time.Second, 10*time.Millisecond)
	assert.ElementsMatch(t, before, mr.Keys(), "closing the old manager deleted shared Redis keys")

	_, found := b.GetSharedTokenBlacklist().Get("revoked-token")
	assert.True(t, found, "the new manager must still see the revocation")
}

func TestUniversalCacheManagerClose_KeepsSharedRedisData(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	m := GetUniversalCacheManagerWithConfig(nil, newIsolationRedisConfig(mr.Addr()).Redis)
	require.NoError(t, m.GetBlacklistCache().Set("revoked-token", true, time.Hour))
	before := mr.Keys()
	require.NotEmpty(t, before)

	// The losing duplicate of a concurrent creation is closed this way.
	require.NoError(t, m.Close())
	assert.ElementsMatch(t, before, mr.Keys(), "Close deleted shared Redis keys")
}

// A request still running on an old handler after the idle close must not
// panic; its reads miss, and the data stays in Redis for the new manager.
func TestCacheManagerLease_UseAfterIdleCloseIsSafe(t *testing.T) {
	isolateCacheLeases(t)
	mr := startIsolationRedis(t)

	old, release := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	old.GetSharedTokenBlacklist().Set("revoked-token", true, time.Hour)
	release()
	require.Eventually(t, func() bool { return managerClosed(old) }, 5*time.Second, 10*time.Millisecond)

	require.NotPanics(t, func() {
		old.GetSharedTokenBlacklist().Set("late-write", true, time.Hour)
		_, _ = old.GetSharedTokenBlacklist().Get("revoked-token")
		old.GetSharedSessionInvalidationCache().Delete("sid:any")
	})

	fresh, releaseFresh := acquireCacheManager(newIsolationRedisConfig(mr.Addr()))
	t.Cleanup(releaseFresh)
	_, found := fresh.GetSharedTokenBlacklist().Get("revoked-token")
	assert.True(t, found, "the revocation must survive the close for the next manager")
}
