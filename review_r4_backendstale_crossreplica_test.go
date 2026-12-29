package traefikoidc

// r4SharedBackend stands for Redis shared by two replicas. failOnce fails one Set without applying
// it (replica A's write timing out).

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
)

type r4SharedBackend struct {
	mu       sync.Mutex
	m        map[string][]byte
	failOnce error
}

func (b *r4SharedBackend) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failOnce != nil {
		err := b.failOnce
		b.failOnce = nil
		return err
	}
	b.m[k] = v
	return nil
}
func (b *r4SharedBackend) Get(_ context.Context, k string) ([]byte, time.Duration, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[k]
	return v, 0, ok, nil
}
func (b *r4SharedBackend) Delete(_ context.Context, k string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.m[k]
	delete(b.m, k)
	return ok, nil
}
func (b *r4SharedBackend) Exists(_ context.Context, k string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.m[k]
	return ok, nil
}
func (b *r4SharedBackend) Clear(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m = map[string][]byte{}
	return nil
}
func (b *r4SharedBackend) GetStats() map[string]interface{} { return nil }
func (b *r4SharedBackend) Close() error                     { return nil }
func (b *r4SharedBackend) Ping(_ context.Context) error     { return nil }

// On a non-MonotonicMarkers cache a larger number is not newer, so a stale mark ends only after
// backendStaleMarkTTL.
func TestR4_BackendStale_CrossReplicaNewerValue_PrefersNewerBackend(t *testing.T) {
	orig := backendStaleMarkTTL
	backendStaleMarkTTL = 50 * time.Millisecond
	t.Cleanup(func() { backendStaleMarkTTL = orig })

	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          logger,
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, shared)
	defer replicaA.Close()

	// A's write times out, so A keeps 2000 and marks the key stale.
	shared.failOnce = context.DeadlineExceeded
	if err := replicaA.Set("k1", int64(2000), time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	// B writes a larger value to the shared backend.
	data, err := replicaA.serialize(int64(3000))
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	if err := shared.Set(context.Background(), replicaA.prefixKey("k1"), data, time.Minute); err != nil {
		t.Fatalf("simulated replica B write failed: %v", err)
	}

	// The mark is fresh, so A keeps its local value.
	value, ok := replicaA.Get("k1")
	if !ok {
		t.Fatal("Get: key not found")
	}
	if got, numeric := sessionInvalidationTime(value); !numeric || got != 2000 {
		t.Fatalf("Get returned %v (%T), want the local 2000 — a non-MonotonicMarkers cache must not let a larger backend number win while the stale mark is still fresh", value, value)
	}

	// After the mark TTL the backend value wins.
	time.Sleep(backendStaleMarkTTL + 150*time.Millisecond)

	value, ok = replicaA.Get("k1")
	if !ok {
		t.Fatal("Get: key not found")
	}
	got, numeric := sessionInvalidationTime(value)
	if !numeric || got != 3000 {
		t.Fatalf("Get returned %v (%T), want 3000 — once the backend-stale mark's bound has elapsed, replica A must serve the backend's current value", value, value)
	}
}

func TestR4_BackendStale_NonMonotonicNumeric_OlderLargerBackendDoesNotClobber(t *testing.T) {
	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          logger,
		Type:            CacheTypeGeneral,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, shared)
	defer replicaA.Close()

	// Seed an older but larger value.
	if err := replicaA.Set("k1", int64(100), time.Minute); err != nil {
		t.Fatalf("seed Set returned error: %v", err)
	}

	// A smaller write times out: A must keep 5.
	shared.failOnce = context.DeadlineExceeded
	if err := replicaA.Set("k1", int64(5), time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	value, ok := replicaA.Get("k1")
	if !ok {
		t.Fatal("Get: key not found")
	}
	got, numeric := sessionInvalidationTime(value)
	if !numeric || got != 5 {
		t.Fatalf("Get returned %v (%T), want the fresh local write 5 — backendValueIsNewer's numeric \"larger wins\" comparison must not apply to a non-MonotonicMarkers cache", value, value)
	}
}

func TestR4_BackendStale_CrossReplicaNewerLogout_InvalidatesSession(t *testing.T) {
	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:           logger,
		Type:             CacheTypeSession,
		DefaultTTL:       25 * time.Hour,
		SkipAutoCleanup:  true,
		MonotonicMarkers: true,
	}, shared)
	defer replicaA.Close()

	oidc := &TraefikOidc{sessionInvalidationCache: &CacheInterfaceWrapper{cache: replicaA}, logger: logger}
	sub := "alice"
	key := oidc.buildSessionInvalidationKey("sub", sub)

	// A's logout write fails (not a timeout): MonotonicMarkers marks stale on any Set error.
	shared.failOnce = backends.ErrCircuitOpen
	if err := replicaA.Set(key, int64(2500), 25*time.Hour); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	// B writes a newer marker.
	data, err := replicaA.serialize(int64(3000))
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	if err := shared.Set(context.Background(), replicaA.prefixKey(key), data, 25*time.Hour); err != nil {
		t.Fatalf("simulated replica B write failed: %v", err)
	}

	createdAt := time.Unix(2800, 0) // between A's 2500 and B's 3000
	if !oidc.isSessionInvalidated("", sub, createdAt) {
		t.Fatal("a session created after replica A's failed logout but before replica B's newer logout must be invalidated once replica A observes B's write")
	}
}
