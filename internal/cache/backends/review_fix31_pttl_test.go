package backends

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A key without expiry reports NoExpiryTTL, not 0, else the caller re-caches an
// expiring value for DefaultTTL.
func TestFIX31_GetNoExpiryReturnsDistinctSentinel(t *testing.T) {
	t.Parallel()

	mr := NewMiniredisServer(t)
	config := DefaultRedisConfig(mr.GetAddr())
	backend, err := NewRedisBackend(config)
	require.NoError(t, err)
	defer backend.Close()

	ctx := context.Background()
	key := "fix31-no-expiry-key"

	// ttl=0 to Set takes the bare-SET path (no expiry attached).
	require.NoError(t, backend.Set(ctx, key, []byte("v"), 0))

	_, ttl, exists, err := backend.Get(ctx, key)
	require.NoError(t, err)
	require.True(t, exists)
	assert.Equal(t, NoExpiryTTL, ttl, "a key with no Redis expiry must report the distinct NoExpiryTTL sentinel, not 0")
}

func TestFIX31_GetWithRealTTLReportsPositiveDuration(t *testing.T) {
	t.Parallel()

	mr := NewMiniredisServer(t)
	config := DefaultRedisConfig(mr.GetAddr())
	backend, err := NewRedisBackend(config)
	require.NoError(t, err)
	defer backend.Close()

	ctx := context.Background()
	key := "fix31-real-ttl-key"

	require.NoError(t, backend.Set(ctx, key, []byte("v"), 10*time.Second))

	_, ttl, exists, err := backend.Get(ctx, key)
	require.NoError(t, err)
	require.True(t, exists)
	assert.NotEqual(t, NoExpiryTTL, ttl)
	// The bound near 10s catches a second-precision TTL read as milliseconds.
	assert.Greater(t, ttl, 9*time.Second)
	assert.LessOrEqual(t, ttl, 10*time.Second)
}
