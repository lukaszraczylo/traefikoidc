package traefikoidc

// A legacy blacklist miss is cached locally for legacyBlacklistMissCacheTTL, so repeats skip the two
// legacy lookups. A real legacy marker is matched against the bytes of serialize(true).

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/require"
)

func newR4BlacklistTestBackend(t *testing.T, mr *miniredis.Miniredis) *backends.RedisBackend {
	t.Helper()
	cfg := backends.DefaultRedisConfig(mr.Addr())
	// One pooled connection keeps the command counts deterministic.
	cfg.PoolSize = 1
	backend, err := backends.NewRedisBackend(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	return backend
}

// A legacy `true` under "token:" still blacklists.
func TestR4_LegacyBlacklistMarker_StillHonoursOldMarker(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	backend := newR4BlacklistTestBackend(t, mr)
	logger := NewLogger("error")
	blacklistCache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), backend)
	t.Cleanup(func() { _ = blacklistCache.Close() })

	legacyKey := "legacy-revoked-jti"
	data, err := blacklistCache.serialize(true)
	require.NoError(t, err)
	require.NoError(t, backend.Set(context.Background(), legacyBlacklistPrefix+legacyKey, data, time.Hour))

	value, found := blacklistCache.Get(legacyKey)
	require.True(t, found, "a pre-upgrade legacy marker must still be found")
	require.Equal(t, true, value, "a legacy marker must still report blacklisted=true")
}

// A claims map under "token:" for the same token is not a revocation marker.
func TestR4_LegacyBlacklistMarker_NonBoolLegacyEntryStaysUnblacklisted(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	backend := newR4BlacklistTestBackend(t, mr)
	logger := NewLogger("error")
	blacklistCache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), backend)
	t.Cleanup(func() { _ = blacklistCache.Close() })

	rawToken := "cached-not-revoked-token"
	claims, err := blacklistCache.serialize(map[string]interface{}{"sub": "user123", "exp": 1234567890})
	require.NoError(t, err)
	require.NoError(t, backend.Set(context.Background(), legacyBlacklistPrefix+rawToken, claims, time.Hour))

	_, found := blacklistCache.Get(rawToken)
	require.False(t, found, "a cached claims map under the legacy namespace must never be misread as a revocation marker")
}

// A second miss in the window skips the legacy lookup.
func TestR4_LegacyBlacklistMarker_RepeatedMissSkipsRedundantLegacyLookup(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	backend := newR4BlacklistTestBackend(t, mr)
	logger := NewLogger("error")
	blacklistCache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), backend)
	t.Cleanup(func() { _ = blacklistCache.Close() })

	key := "never-revoked-raw-token"

	// Warm the connection on another key so setup cost is excluded.
	_, _ = blacklistCache.Get("warmup-key-unrelated")

	before := mr.CommandCount()
	_, found := blacklistCache.Get(key)
	require.False(t, found)
	afterFirst := mr.CommandCount()
	firstCost := afterFirst - before
	// Each Get costs a health-check PING plus GET: for the hashed name and for the raw
	// "blacklist:" and "token:" names of earlier releases.
	require.Equal(t, 6, firstCost, "a first-ever miss costs a PING+GET for the hashed name and for both raw names")

	_, found = blacklistCache.Get(key)
	require.False(t, found)
	afterSecond := mr.CommandCount()
	secondCost := afterSecond - afterFirst

	require.Equal(t, 2, secondCost,
		"a repeated blacklist miss for the SAME key within the local miss window must skip the extra legacy-namespace Redis lookup (only the main-namespace PING+GET should run), not repeat it on every call")
}
