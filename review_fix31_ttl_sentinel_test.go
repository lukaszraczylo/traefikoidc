package traefikoidc

import (
	"context"
	"testing"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
)

// fix31Backend reports a fixed TTL, as RedisBackend does with 0 (under a second left) or
// NoExpiryTTL.
type fix31Backend struct {
	val []byte
	ttl time.Duration
}

func (b *fix31Backend) Set(_ context.Context, _ string, _ []byte, _ time.Duration) error {
	return nil
}
func (b *fix31Backend) Get(_ context.Context, _ string) ([]byte, time.Duration, bool, error) {
	return b.val, b.ttl, true, nil
}
func (b *fix31Backend) Delete(_ context.Context, _ string) (bool, error) { return true, nil }
func (b *fix31Backend) Exists(_ context.Context, _ string) (bool, error) { return true, nil }
func (b *fix31Backend) Clear(_ context.Context) error                    { return nil }
func (b *fix31Backend) GetStats() map[string]interface{}                 { return nil }
func (b *fix31Backend) Close() error                                     { return nil }
func (b *fix31Backend) Ping(_ context.Context) error                     { return nil }

// A backend TTL of 0 means almost expired, not unknown: re-populating the local copy with
// DefaultTTL would serve it long past expiry (25h for invalidations).
func TestFIX31_ZeroTTLDoesNotRepopulateForDefaultTTL(t *testing.T) {
	backend := &fix31Backend{val: []byte(`"v"`), ttl: 0}

	cache := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:       CacheTypeToken,
		DefaultTTL: time.Hour,
		MaxSize:    100,
		Logger:     NewLogger("error"),
	}, backend)
	defer cache.Close()

	value, ok := cache.Get("key")
	if !ok {
		t.Fatal("backend hit should still return the value even when not repopulating locally")
	}
	if value != "v" {
		t.Fatalf("value = %v, want v", value)
	}

	item, exists := cache.items["key"]
	if !exists {
		// Not caching locally also satisfies this.
		return
	}
	remaining := time.Until(item.ExpiresAt)
	if remaining > 5*time.Second {
		t.Fatalf("local cache TTL should not be repopulated for DefaultTTL on a zero-TTL backend hit, got %v remaining (DefaultTTL=1h)", remaining)
	}
}

// NoExpiryTTL still re-populates with DefaultTTL.
func TestFIX31_NoExpirySentinelStillRepopulatesForDefaultTTL(t *testing.T) {
	backend := &fix31Backend{val: []byte(`"v"`), ttl: backends.NoExpiryTTL}

	cache := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:       CacheTypeToken,
		DefaultTTL: time.Hour,
		MaxSize:    100,
		Logger:     NewLogger("error"),
	}, backend)
	defer cache.Close()

	if _, ok := cache.Get("key"); !ok {
		t.Fatal("backend hit should return a value")
	}

	item := cache.items["key"]
	if item == nil {
		t.Fatal("a no-expiry backend hit should still populate the local cache")
	}
	remaining := time.Until(item.ExpiresAt)
	if remaining < 30*time.Minute || remaining > time.Hour {
		t.Fatalf("local cache TTL should track DefaultTTL (~1h) for a no-expiry backend entry, got %v", remaining)
	}
}
