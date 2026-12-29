package traefikoidc

import (
	"testing"
	"time"
)

// assertFastRLockPath checks that getLocal for ct takes the RLock path: holding c.mu.RLock, a
// fast-path Get completes and a Lock() slow-path Get blocks.
func assertFastRLockPath(t *testing.T, ct CacheType, wantFast bool) {
	t.Helper()

	c := NewUniversalCache(UniversalCacheConfig{
		Type:       ct,
		MaxSize:    100,
		DefaultTTL: time.Minute,
		Logger:     NewLogger("error"),
	})
	defer c.Close()

	if err := c.SetLocal("k", "v", time.Minute); err != nil {
		t.Fatalf("SetLocal: %v", err)
	}

	c.mu.RLock()

	getDone := make(chan struct{})
	go func() {
		c.Get("k")
		close(getDone)
	}()

	completedWhileRLocked := false
	select {
	case <-getDone:
		completedWhileRLocked = true
	case <-time.After(150 * time.Millisecond):
		completedWhileRLocked = false
	}

	c.mu.RUnlock()

	// Let the goroutine finish so nothing leaks into the next subtest.
	if !completedWhileRLocked {
		<-getDone
	}

	if completedWhileRLocked != wantFast {
		if wantFast {
			t.Fatalf("cache type %s: Get blocked behind a held RLock; getLocal is not using the RLock fast path", ct)
		}
		t.Fatalf("cache type %s: Get completed while a concurrent RLock was held; expected it to serialize behind the exclusive Lock path", ct)
	}
}

// Blacklist lookups must use getLocal's RLock fast path, or one expired entry serializes every
// concurrent JWT verification under yaegi.
func TestFIX15_FastPathCacheTypesTable(t *testing.T) {
	fastPathTypes := []CacheType{
		CacheTypeToken,
		CacheTypeJWK,
		CacheTypeSession,
		CacheTypeIntrospection,
		CacheTypeBlacklist,
	}
	slowPathTypes := []CacheType{
		CacheTypeMetadata,
		CacheTypeGeneral,
	}

	for _, ct := range fastPathTypes {
		ct := ct
		t.Run(string(ct)+"_fast_path", func(t *testing.T) {
			assertFastRLockPath(t, ct, true)
		})
	}
	for _, ct := range slowPathTypes {
		ct := ct
		t.Run(string(ct)+"_slow_path", func(t *testing.T) {
			assertFastRLockPath(t, ct, false)
		})
	}
}

// Concurrent Gets on a CacheTypeBlacklist cache do not queue on the exclusive lock.
func TestFIX15_ConcurrentBlacklistGetsDoNotSerialize(t *testing.T) {
	c := NewUniversalCache(UniversalCacheConfig{
		Type:       CacheTypeBlacklist,
		MaxSize:    100,
		DefaultTTL: time.Minute,
		Logger:     NewLogger("error"),
	})
	defer c.Close()

	if err := c.SetLocal("jti1", true, time.Minute); err != nil {
		t.Fatalf("SetLocal: %v", err)
	}
	if err := c.SetLocal("jti2", true, time.Minute); err != nil {
		t.Fatalf("SetLocal: %v", err)
	}

	const readers = 2
	done := make(chan struct{}, readers)

	c.mu.RLock()
	go func() { c.Get("jti1"); done <- struct{}{} }()
	go func() { c.Get("jti2"); done <- struct{}{} }()

	timeout := time.After(200 * time.Millisecond)
	completed := 0
	for completed < readers {
		select {
		case <-done:
			completed++
		case <-timeout:
			c.mu.RUnlock()
			t.Fatalf("only %d/%d concurrent blacklist Gets completed while a reader held c.mu.RLock(); they are serializing on the exclusive lock", completed, readers)
		}
	}
	c.mu.RUnlock()
}
