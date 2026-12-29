package traefikoidc

import (
	"fmt"
	"testing"
	"time"
)

// The failure tracker's map-growth sweep must not discard in-progress counters. An untripped entry
// has a zero penaltyUntil, so judging staleness by penaltyUntil alone deletes it.

// Threshold 3: two failures, 1025 other IPs (crossing the sweep threshold), then a third failure
// must still block.
func TestBearerFailureTracker_SweepDoesNotDiscardFreshCounters(t *testing.T) {
	b := newBearerFailureTracker(3, 60*time.Second, 60*time.Second)

	b.recordFailure("target-ip")
	b.recordFailure("target-ip")

	for i := 0; i < defaultBearerEntrySweepThreshold+1; i++ {
		b.recordFailure(fmt.Sprintf("other-ip-%d", i))
	}

	b.recordFailure("target-ip")

	blocked, _ := b.blocked("target-ip")
	if !blocked {
		t.Fatal("a source whose failures are recent (within the window) must not lose its count to the map-growth sweep, and must trip the penalty box on its 3rd failure")
	}
}

// A stale untripped entry is still swept, or the map is unbounded.
func TestBearerFailureTracker_SweepRemovesTrulyStaleEntries(t *testing.T) {
	b := newBearerFailureTracker(20, 60*time.Second, 60*time.Second)

	b.mu.Lock()
	b.entries["stale-ip"] = &bearerFailureEntry{
		firstFailureAt: time.Now().Add(-time.Hour), // well outside the 60s window
		count:          1,
	}
	b.mu.Unlock()

	for i := 0; i < defaultBearerEntrySweepThreshold+1; i++ {
		b.recordFailure(fmt.Sprintf("filler-ip-%d", i))
	}

	b.mu.Lock()
	_, stillPresent := b.entries["stale-ip"]
	b.mu.Unlock()
	if stillPresent {
		t.Fatal("an untripped entry whose firstFailureAt is outside the window must still be swept once the map grows past the threshold")
	}
}
