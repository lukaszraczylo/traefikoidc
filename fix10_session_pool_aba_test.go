package traefikoidc

// A request's deferred pool return must not release a session that session.Clear() already
// returned and another request re-acquired (ABA on the CAS), so the return is gated on the owner
// generation. sync.Pool reuse is unspecified, so the test recreates the re-acquire by setting the
// handout fields directly.

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A stale deferred return is a no-op against the new owner.
func TestSessionPoolReturn_StaleGenerationDoesNotReleaseNewOwner(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	r1 := httptest.NewRequest("GET", "https://app.example.com/", nil)
	o, err := sm.GetSession(r1)
	if err != nil {
		t.Fatalf("GetSession (request A): %v", err)
	}
	// ServeHTTP captures the generation after acquiring and defers a gated return.
	staleGen := o.ownerGeneration()

	if err := o.Clear(r1, httptest.NewRecorder()); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if o.inUse.Load() {
		t.Fatalf("Clear must return the object to the pool (inUse still true)")
	}

	// Reproduce a real handout on the same object. sessionOwner must hold the new generation: left
	// at 0 it would look free, not owned by someone else.
	o.sessionOwner.Store(o.generation.Add(1))
	o.inUse.Store(true)
	o.SetUserIdentifier("bob")

	if staleGen == o.ownerGeneration() {
		t.Fatalf("test setup bug: new owner's generation (%d) must differ from the captured stale generation (%d)", o.ownerGeneration(), staleGen)
	}

	// The stale deferred return fires after the new owner started using the object.
	o.returnToPoolIfOwner(staleGen)

	if !o.inUse.Load() {
		t.Fatalf("stale deferred return (captured generation %d) released a session owned by another holder (current generation %d)", staleGen, o.ownerGeneration())
	}
	if o.GetUserIdentifier() != "bob" {
		t.Fatalf("stale deferred return corrupted the new owner's session data: got user %q, want \"bob\"", o.GetUserIdentifier())
	}

	o.returnToPoolSafely()
}

// Control: a current-generation return still returns the object, so sessions do not leak.
func TestSessionPoolReturn_CurrentGenerationStillReturns(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	r := httptest.NewRequest("GET", "https://app.example.com/", nil)
	s, err := sm.GetSession(r)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	gen := s.ownerGeneration()

	s.returnToPoolIfOwner(gen)

	if s.inUse.Load() {
		t.Fatalf("returnToPoolIfOwner with the current generation must return the object to the pool (inUse still true)")
	}
}
