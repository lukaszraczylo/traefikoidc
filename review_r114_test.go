package traefikoidc

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/require"
)

// The blacklist and introspection caches must not compose the same Redis key, or an introspection
// write clobbers a revocation marker.
func TestBlacklist_NoIntrospectionKeyCollision_Redis(t *testing.T) {
	t.Parallel()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()

	redisConfig := backends.DefaultRedisConfig(mr.Addr())
	redisConfig.RedisPrefix = "test:"
	backend, err := backends.NewRedisBackend(redisConfig)
	require.NoError(t, err)
	defer backend.Close()

	blacklist := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:       CacheTypeBlacklist,
		MaxSize:    1000,
		DefaultTTL: 24 * time.Hour,
	}, backend)
	defer blacklist.Close()

	introsp := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:       CacheTypeIntrospection,
		MaxSize:    1000,
		DefaultTTL: 5 * time.Minute,
	}, backend)
	defer introsp.Close()

	raw := "opaque.signed.revoked-token"

	// Revoke: marker at blacklist:<raw>.
	require.NoError(t, blacklist.Set(raw, true, time.Hour))

	// Cache introspection for the same token at introspection:<raw>.
	require.NoError(t, introsp.Set(raw, &IntrospectionResponse{Active: true}, time.Minute))

	// Still revoked.
	v, ok := blacklist.Get(raw)
	require.True(t, ok, "blacklist entry must exist for a revoked token")
	revoked, isBool := v.(bool)
	require.True(t, isBool, "blacklist value must be a bool, got %T (introspection clobbered the key?)", v)
	require.True(t, revoked, "revoked opaque token must remain blacklisted")
}
