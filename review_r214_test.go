package traefikoidc

import (
	"fmt"
	"testing"
	"time"
)

// The failure tracker is bounded once entries age past the window. A fresh flood may exceed the
// sweep threshold, so in-progress counters are not discarded.
func TestBearerFailureTrackerSweepBoundsMemory(t *testing.T) {
	bt := newBearerFailureTracker(20, time.Minute, time.Minute)

	const n = 5000
	for i := 0; i < n; i++ {
		bt.recordFailure(fmt.Sprintf("10.0.%d.%d", (i/256)%256, i%256))
	}

	bt.mu.Lock()
	freshSize := len(bt.entries)
	bt.mu.Unlock()
	t.Logf("bearer tracker map size after %d fresh distinct sources: %d", n, freshSize)
	if freshSize != n {
		t.Fatalf("a flood of fresh (within-window) sources must NOT be swept — that would let an attacker evict other sources' in-progress counters (FIX-28); got size=%d, want=%d", freshSize, n)
	}

	// Age all entries past the window.
	bt.mu.Lock()
	past := time.Now().Add(-2 * time.Minute)
	staleKeys := make([]string, 0, len(bt.entries))
	for k, e := range bt.entries {
		e.firstFailureAt = past
		staleKeys = append(staleKeys, k)
	}
	nextSweepAt := bt.nextSweepAt
	sweepsBefore := bt.sweepPasses
	bt.mu.Unlock()

	// The sweep runs only at nextSweepAt, so record new failures until it fires, then check the
	// aged keys are gone. Total size is not bounded here.
	for i := 0; ; i++ {
		bt.recordFailure(fmt.Sprintf("phase2-filler-%d", i))
		bt.mu.Lock()
		triggered := bt.sweepPasses > sweepsBefore
		bt.mu.Unlock()
		if triggered {
			break
		}
		if i > 4*nextSweepAt {
			t.Fatalf("sweep did not trigger after %d additional fresh failures (nextSweepAt=%d)", i, nextSweepAt)
		}
	}

	bt.mu.Lock()
	defer bt.mu.Unlock()
	for _, k := range staleKeys {
		if _, present := bt.entries[k]; present {
			t.Fatalf("stale entry %q (aged past the window before the amortized sweep triggered) must be gone once the next sweep fires", k)
		}
	}
}

// nextSweepAt doubles after each sweep, so full-map scans grow logarithmically with a flood of
// sources.
func TestBearerFailureTrackerSweepAmortized(t *testing.T) {
	bt := newBearerFailureTracker(20, time.Minute, time.Minute)

	const n = 30000
	for i := 0; i < n; i++ {
		bt.recordFailure(fmt.Sprintf("172.%d.%d.%d", (i/65536)%256, (i/256)%256, i%256))
	}

	bt.mu.Lock()
	sweeps := bt.sweepPasses
	size := len(bt.entries)
	bt.mu.Unlock()

	t.Logf("bearer tracker: %d fresh distinct sources triggered %d full-map sweep passes (map size=%d)", n, sweeps, size)
	if size != n {
		t.Fatalf("every fresh distinct source must be retained, got size=%d want=%d", size, n)
	}
	if sweeps > 6 {
		t.Fatalf("recording %d fresh distinct sources triggered %d full-map sweep passes, want <= 6 with amortized doubling (FIX-28); HEAD (static per-call threshold) triggers roughly one sweep per call above the threshold (~%d)", n, sweeps, n-defaultBearerEntrySweepThreshold)
	}
}
