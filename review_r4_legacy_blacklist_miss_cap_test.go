package traefikoidc

// legacyBlacklistMissUntil is keyed by a sha256 of caller-controlled tokens and capped at MaxSize,
// so unique bearer tokens cannot grow it without bound.

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Unique misses never grow the miss map past MaxSize, and a real legacy marker is still honored at
// capacity.
func TestR4_LegacyBlacklistMiss_BoundedByMaxSize(t *testing.T) {
	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	const capSize = 5
	cfg := newBlacklistCacheConfig(logger)
	cfg.MaxSize = capSize
	blacklistCache := NewUniversalCacheWithBackend(cfg, shared)
	defer blacklistCache.Close()

	// Many distinct tokens that all miss.
	const uniqueMisses = capSize * 4
	for i := 0; i < uniqueMisses; i++ {
		key := fmt.Sprintf("never-revoked-raw-token-%d", i)
		if _, found := blacklistCache.Get(key); found {
			t.Fatalf("unexpected hit for key %q that was never set", key)
		}
	}

	blacklistCache.legacyBlacklistMissMu.Lock()
	got := len(blacklistCache.legacyBlacklistMissUntil)
	blacklistCache.legacyBlacklistMissMu.Unlock()
	if got > capSize {
		t.Fatalf("legacyBlacklistMissUntil has %d entries after %d unique misses, want <= %d (the cache's configured MaxSize)", got, uniqueMisses, capSize)
	}

	// A real legacy marker for another key is still honored.
	legacyKey := "actually-revoked-jti"
	data, err := blacklistCache.serialize(true)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	if err := shared.Set(context.Background(), legacyBlacklistPrefix+legacyKey, data, time.Hour); err != nil {
		t.Fatalf("simulated legacy write failed: %v", err)
	}

	value, found := blacklistCache.Get(legacyKey)
	if !found {
		t.Fatalf("a genuine legacy marker for %q must still be found while the miss-cache is at capacity", legacyKey)
	}
	if value != true {
		t.Fatalf("Get(%q) = %v, want true", legacyKey, value)
	}
}
