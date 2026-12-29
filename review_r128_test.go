package traefikoidc

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/require"
)

// The blacklist has its own Redis namespace: sharing "token:" made cached claims read as
// blacklisted and let token writes clobber revocation markers.
func TestBlacklist_TokenCacheNamespaceIsolation_Redis(t *testing.T) {
	t.Parallel()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()

	redisConfig := backends.DefaultRedisConfig(mr.Addr())
	redisConfig.RedisPrefix = "iso:"
	backend, err := backends.NewRedisBackend(redisConfig)
	require.NoError(t, err)
	defer backend.Close()

	blacklist := NewUniversalCacheWithBackend(newBlacklistCacheConfig(nil), backend)
	t.Cleanup(func() { _ = blacklist.Close() })
	tokenCache := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:       CacheTypeToken,
		MaxSize:    1000,
		DefaultTTL: time.Hour,
	}, backend)
	t.Cleanup(func() { _ = tokenCache.Close() })

	// A valid token with cached claims is not blacklisted.
	tok := "valid.signed.token"
	require.NoError(t, tokenCache.Set(tok, []string{"cid"}, time.Hour))
	if _, found := blacklist.Get(tok); found {
		t.Fatal("valid token whose claims are cached must not be reported blacklisted")
	}

	// A blacklist marker survives a token-cache write of the same raw token.
	revoked := "revoked.signed.token"
	require.NoError(t, blacklist.Set(revoked, true, time.Hour))
	require.NoError(t, tokenCache.Set(revoked, []string{"cid"}, time.Hour))
	v, found := blacklist.Get(revoked)
	require.True(t, found, "blacklist entry must survive a same-token cache write")
	isBool, ok := v.(bool)
	require.True(t, ok, "blacklist value must remain a bool, got %T", v)
	require.True(t, isBool, "revoked token must remain blacklisted")
}
