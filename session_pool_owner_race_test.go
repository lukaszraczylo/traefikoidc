package traefikoidc

// Regression test for returnToPoolIfOwner: the owner check and the release are one CompareAndSwap
// on sessionOwner, which a release zeroes and a handout sets to a never-reused generation. With
// two separate atomics, a stale return could release a session already handed to a new owner
// (cross-request bleed).
//
// The test frees an object, then races a stale returnToPoolIfOwner against the writes
// GetSession/newSession make on handout. It detects the race only statistically and needs
// GOMAXPROCS>=2, so it skips otherwise.
import (
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionPoolReturnIfOwner_ConcurrentHandoutRace(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("needs GOMAXPROCS>=2 to interleave a stale return with a concurrent handout")
	}

	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	const iterations = 400_000

	o := &SessionData{manager: sm}
	var hits int32

	for i := 0; i < iterations; i++ {
		// Handed out at generation gen, as ServeHTTP captures it.
		gen := o.generation.Add(1)
		o.sessionOwner.Store(gen)
		o.inUse.Store(true)

		// The owner's Clear releases it, on the goroutine whose deferred return runs later.
		o.sessionOwner.Store(0)
		o.inUse.Store(false)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			// stale deferred return racing a reacquire
			o.returnToPoolIfOwner(gen)
		}()
		go func() {
			defer wg.Done()
			// The writes GetSession/newSession make on handout, in order.
			newGen := o.generation.Add(1)
			o.sessionOwner.Store(newGen)
			o.inUse.Store(true)
		}()
		wg.Wait()

		// The new owner's claim survives.
		if o.sessionOwner.Load() == 0 || !o.inUse.Load() {
			atomic.AddInt32(&hits, 1)
		}

		// reset for the next iteration
		o.inUse.Store(false)
		o.sessionOwner.Store(0)
	}

	if hits > 0 {
		t.Fatalf("stale returnToPoolIfOwner released a concurrently re-acquired session in %d/%d iterations (want 0)", hits, iterations)
	}
}
