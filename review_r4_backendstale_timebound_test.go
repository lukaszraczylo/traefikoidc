package traefikoidc

// For values without a numeric order (strings, maps), the stale mark expires after
// backendStaleMarkTTL, so another replica's later write is not shadowed for the local TTL.

import (
	"context"
	"testing"
	"time"
)

// While the mark is fresh, another replica's string value does not replace the local one.
func TestR4_BackendStale_StringValue_WithinBound_KeepsLocalValue(t *testing.T) {
	orig := backendStaleMarkTTL
	backendStaleMarkTTL = 200 * time.Millisecond
	t.Cleanup(func() { backendStaleMarkTTL = orig })

	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          logger,
		Type:            CacheTypeGeneral,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, shared)
	defer replicaA.Close()

	// A's write times out and A keeps the fresh value.
	shared.failOnce = context.DeadlineExceeded
	if err := replicaA.Set("dcr:client-x", `{"client_id":"A"}`, time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	// Another replica writes while the mark is fresh.
	data, err := replicaA.serialize(`{"client_id":"B"}`)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	if err := shared.Set(context.Background(), replicaA.prefixKey("dcr:client-x"), data, time.Minute); err != nil {
		t.Fatalf("simulated other-replica write failed: %v", err)
	}

	value, ok := replicaA.Get("dcr:client-x")
	if !ok {
		t.Fatal("Get: key not found")
	}
	if value != `{"client_id":"A"}` {
		t.Fatalf("Get returned %v, want the local value %q — the fresh backend-stale mark must still protect a same-replica write that survived a timed-out Set", value, `{"client_id":"A"}`)
	}
}

// After the mark TTL the other replica's string value is served.
func TestR4_BackendStale_StringValue_AfterBound_ServesNewerBackend(t *testing.T) {
	orig := backendStaleMarkTTL
	backendStaleMarkTTL = 50 * time.Millisecond
	t.Cleanup(func() { backendStaleMarkTTL = orig })

	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	replicaA := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:          logger,
		Type:            CacheTypeGeneral,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, shared)
	defer replicaA.Close()

	shared.failOnce = context.DeadlineExceeded
	if err := replicaA.Set("dcr:client-x", `{"client_id":"A"}`, time.Minute); err != nil {
		t.Fatalf("Set returned error: %v", err)
	}

	data, err := replicaA.serialize(`{"client_id":"B"}`)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	if err := shared.Set(context.Background(), replicaA.prefixKey("dcr:client-x"), data, time.Minute); err != nil {
		t.Fatalf("simulated other-replica write failed: %v", err)
	}

	// Let the mark expire.
	time.Sleep(backendStaleMarkTTL + 150*time.Millisecond)

	value, ok := replicaA.Get("dcr:client-x")
	if !ok {
		t.Fatal("Get: key not found")
	}
	if value != `{"client_id":"B"}` {
		t.Fatalf("Get returned %v, want the newer backend value %q once the backend-stale mark's bound has elapsed — a non-numeric value must not stay pinned to the local write forever", value, `{"client_id":"B"}`)
	}
}
