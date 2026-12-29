package traefikoidc

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// fix04Backend applies every Set, can report a failure anyway, and records Delete calls.
type fix04Backend struct {
	m            map[string][]byte
	setErr       error
	deleteCalled bool
}

func (b *fix04Backend) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	b.m[k] = v
	return b.setErr
}
func (b *fix04Backend) Get(_ context.Context, k string) ([]byte, time.Duration, bool, error) {
	v, ok := b.m[k]
	return v, 0, ok, nil
}
func (b *fix04Backend) Delete(_ context.Context, k string) (bool, error) {
	b.deleteCalled = true
	delete(b.m, k)
	return true, nil
}
func (b *fix04Backend) Exists(_ context.Context, k string) (bool, error) {
	_, ok := b.m[k]
	return ok, nil
}
func (b *fix04Backend) Clear(_ context.Context) error {
	b.m = map[string][]byte{}
	return nil
}
func (b *fix04Backend) GetStats() map[string]interface{} { return nil }
func (b *fix04Backend) Close() error                     { return nil }
func (b *fix04Backend) Ping(_ context.Context) error     { return nil }

// A Set that returns context.DeadlineExceeded may have landed (a slow Redis SET), so
// UniversalCache.Set must not Delete: on blacklist or invalidation keys that erases a revocation
// marker other replicas rely on.
func TestFIX04_DeadlineExceededSetDoesNotDeleteAppliedWrite(t *testing.T) {
	fb := &fix04Backend{m: map[string][]byte{}, setErr: context.DeadlineExceeded}
	uc := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          NewLogger("error"),
		Type:            CacheTypeToken,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, fb)
	defer uc.Close()

	if err := uc.Set("k1", "v1", time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	if fb.deleteCalled {
		t.Fatal("Set must not Delete a backend entry after a context-deadline Set error")
	}
	if _, ok := fb.m["token:k1"]; !ok {
		t.Fatal("the applied write must remain in the backend after a deadline-exceeded Set")
	}
}

// Blacklist values are revocation markers, so no Set failure may Delete an existing one.
func TestFIX04_BlacklistSetFailureNeverDeletes(t *testing.T) {
	fb := &fix04Backend{m: map[string][]byte{}, setErr: fmt.Errorf("backend down")}
	uc := NewUniversalCacheWithBackend(newBlacklistCacheConfig(NewLogger("error")), fb)

	if err := uc.Set("jti1", true, time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	if fb.deleteCalled {
		t.Fatal("Set on the blacklist cache must never Delete an existing backend marker, even for a non-timeout Set error")
	}
}

// On a plain cache a non-timeout Set failure still deletes the stale backend entry, so Get falls
// through to the fresh local value.
func TestFIX04_NonMonotonicNonTimeoutSetFailureStillDeletes(t *testing.T) {
	fb := &fix04Backend{m: map[string][]byte{}, setErr: fmt.Errorf("backend down")}
	uc := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          NewLogger("error"),
		Type:            CacheTypeToken,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, fb)
	defer uc.Close()

	if err := uc.Set("k1", "v1", time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	if !fb.deleteCalled {
		t.Fatal("a non-timeout Set failure on a plain cache must still Delete the stale backend entry (R162)")
	}
}

// fix04StaleBackend fails Set without applying it, as a client that gives up before the server
// runs the command.
type fix04StaleBackend struct {
	m        map[string][]byte
	failNext bool
	failErr  error
}

func (b *fix04StaleBackend) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	if b.failNext {
		return b.failErr
	}
	b.m[k] = v
	return nil
}
func (b *fix04StaleBackend) Get(_ context.Context, k string) ([]byte, time.Duration, bool, error) {
	v, ok := b.m[k]
	return v, 0, ok, nil
}
func (b *fix04StaleBackend) Delete(_ context.Context, k string) (bool, error) {
	_, ok := b.m[k]
	delete(b.m, k)
	return ok, nil
}
func (b *fix04StaleBackend) Exists(_ context.Context, k string) (bool, error) {
	_, ok := b.m[k]
	return ok, nil
}
func (b *fix04StaleBackend) Clear(_ context.Context) error {
	b.m = map[string][]byte{}
	return nil
}
func (b *fix04StaleBackend) GetStats() map[string]interface{} { return nil }
func (b *fix04StaleBackend) Close() error                     { return nil }
func (b *fix04StaleBackend) Ping(_ context.Context) error     { return nil }

// After a timed-out Set the backend may hold an older value; Get must prefer the fresh local one.
func TestFIX04_TimeoutSetFailureServesFreshLocalNotStale(t *testing.T) {
	backend := &fix04StaleBackend{m: map[string][]byte{}}
	uc := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          NewLogger("error"),
		Type:            CacheTypeToken,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, backend)
	defer uc.Close()

	oldData, err := uc.serialize("old")
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	backend.m[uc.prefixKey("k1")] = oldData

	backend.failNext = true
	backend.failErr = context.DeadlineExceeded
	if err := uc.Set("k1", "fresh", time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	value, ok := uc.Get("k1")
	if !ok || value != "fresh" {
		t.Fatalf("Get returned (%v, %v), want fresh", value, ok)
	}
}

// Invalidation timestamps are compared by value: when a newer logout's Set times out,
// isSessionInvalidated must use the local write, not the older backend timestamp.
func TestFIX04_SessionInvalidationNewerLogoutDeadlineServesFreshLocal(t *testing.T) {
	backend := &fix04StaleBackend{m: map[string][]byte{}}
	logger := NewLogger("error")
	uc := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:           logger,
		Type:             CacheTypeSession,
		DefaultTTL:       25 * time.Hour,
		SkipAutoCleanup:  true,
		MonotonicMarkers: true,
	}, backend)
	defer uc.Close()

	oidc := &TraefikOidc{sessionInvalidationCache: &CacheInterfaceWrapper{cache: uc}, logger: logger}
	sid := "sess-1"
	key := oidc.buildSessionInvalidationKey("sid", sid)

	oldData, err := uc.serialize(int64(1000))
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	backend.m[uc.prefixKey(key)] = oldData

	backend.failNext = true
	backend.failErr = context.DeadlineExceeded
	if err := uc.Set(key, int64(2000), 25*time.Hour); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	createdAt := time.Unix(1500, 0)
	if !oidc.isSessionInvalidated(sid, "", createdAt) {
		t.Fatal("session created at 1500 not invalidated after logout at 2000; cache returned old 1000")
	}
}

// The same for a non-timeout backend error: MonotonicMarkers skips Delete for any error.
func TestFIX04_SessionInvalidationNewerLogoutErrorReplyServesFreshLocal(t *testing.T) {
	backend := &fix04StaleBackend{m: map[string][]byte{}}
	logger := NewLogger("error")
	uc := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:           logger,
		Type:             CacheTypeSession,
		DefaultTTL:       25 * time.Hour,
		SkipAutoCleanup:  true,
		MonotonicMarkers: true,
	}, backend)
	defer uc.Close()

	oidc := &TraefikOidc{sessionInvalidationCache: &CacheInterfaceWrapper{cache: uc}, logger: logger}
	sid := "sess-2"
	key := oidc.buildSessionInvalidationKey("sid", sid)

	oldData, err := uc.serialize(int64(1000))
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	backend.m[uc.prefixKey(key)] = oldData

	backend.failNext = true
	backend.failErr = fmt.Errorf("redis command error reply: OOM command not allowed")
	if err := uc.Set(key, int64(2000), 25*time.Hour); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	createdAt := time.Unix(1500, 0)
	if !oidc.isSessionInvalidated(sid, "", createdAt) {
		t.Fatal("session created at 1500 not invalidated after logout at 2000; cache returned old 1000")
	}
}
