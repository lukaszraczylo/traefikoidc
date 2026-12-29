package traefikoidc

import (
	"testing"
	"time"
)

// newOrphanTestCache builds a Token-type cache with background cleanup disabled
// so the test fully controls lruList/items state.
func newOrphanTestCache(maxMem int64) *UniversalCache {
	return NewUniversalCache(UniversalCacheConfig{
		Type:              CacheTypeToken,
		DefaultTTL:        time.Hour,
		MaxSize:           1_000_000, // large: keep the size-branch out of the way
		MaxMemoryBytes:    maxMem,
		EnableMemoryLimit: maxMem > 0,
		SkipAutoCleanup:   true,
		EnableAutoCleanup: false,
	})
}

// Repopulating one key via updateLocalCache must not leave orphan lruList elements.
func TestUpdateLocalCache_NoOrphanElements(t *testing.T) {
	c := newOrphanTestCache(0) // no memory limit, so no eviction
	const key = "same-key"

	for range 5 {
		if err := c.updateLocalCache(key, "v", time.Hour); err != nil {
			t.Fatalf("updateLocalCache: %v", err)
		}
	}

	c.mu.RLock()
	listLen := c.lruList.Len()
	itemCount := len(c.items)
	c.mu.RUnlock()

	if itemCount != 1 {
		t.Fatalf("items: got %d want 1", itemCount)
	}
	if listLen != 1 {
		t.Fatalf("ORPHAN BUG: lruList.Len()=%d but items=%d (one list element per key expected)", listLen, itemCount)
	}
}

// Orphan elements made eviction loop forever while holding c.mu: after the key is deleted,
// evictOldest no-ops on the rest. The loop must terminate.
func TestUpdateLocalCache_EvictionTerminates(t *testing.T) {
	c := newOrphanTestCache(0) // no memory limit, to build up orphans
	const key = "same-key"

	// Three same-key sets.
	for range 3 {
		if err := c.updateLocalCache(key, "v", time.Hour); err != nil {
			t.Fatalf("seed updateLocalCache: %v", err)
		}
	}

	// A tiny memory limit makes the next call enter the eviction loop.
	c.mu.Lock()
	c.config.MaxMemoryBytes = 1
	c.mu.Unlock()

	done := make(chan struct{})
	go func() {
		_ = c.updateLocalCache(key, "v", time.Hour) // triggers the eviction loop
		close(done)
	}()

	select {
	case <-done:
		// the loop returned
	case <-time.After(2 * time.Second):
		t.Fatal("INFINITE LOOP: eviction loop did not terminate within 2s (orphan whose key was deleted is never removed from lruList)")
	}
}
