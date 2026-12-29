package pool

import (
	"sync"
	"testing"
)

// resetGlobalTransportPoolForTest cancels the pool cleanup and clears the
// singleton and its Once; without the Once reset GetTransportPool returns nil.
// Kept in a _test.go file so it never ships in the plugin.
func resetGlobalTransportPoolForTest() {
	if globalTransportPool != nil && globalTransportPool.cancel != nil {
		globalTransportPool.cancel()
	}
	transportPoolOnce = sync.Once{}
	globalTransportPool = nil
}

// Concurrent first calls must not race. Meaningful only with -race.
func TestGetTransportPool_ConcurrentFirstCall(t *testing.T) {
	resetGlobalTransportPoolForTest()
	defer resetGlobalTransportPoolForTest()

	const n = 50
	results := make([]*TransportPool, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			results[i] = GetTransportPool()
		}(i)
	}
	wg.Wait()

	if results[0] == nil {
		t.Fatal("GetTransportPool returned nil")
	}
	for i := 1; i < n; i++ {
		if results[i] != results[0] {
			t.Fatalf("GetTransportPool returned different instances across concurrent first calls: results[0]=%p results[%d]=%p", results[0], i, results[i])
		}
	}
}
