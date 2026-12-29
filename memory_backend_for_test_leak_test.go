package traefikoidc

import (
	"net"
	"testing"
	"time"
)

// NewMemoryBackendForTest must close its miniredis server via t.Cleanup; backend.Close() closes
// only the client pool, so the listener would leak.
func TestNewMemoryBackendForTest_ClosesMiniredisOnCleanup(t *testing.T) {
	var addr string

	t.Run("inner", func(st *testing.T) {
		backend, err := NewMemoryBackendForTest(st)
		if err != nil {
			st.Fatalf("NewMemoryBackendForTest: %v", err)
		}
		st.Cleanup(func() { _ = backend.Close() })

		a, ok := backend.GetStats()["address"].(string)
		if !ok || a == "" {
			st.Fatalf("backend.GetStats()[\"address\"] not a non-empty string: %v", backend.GetStats()["address"])
		}
		addr = a
	})

	// The subtest's cleanups have run, so nothing may still listen on addr.
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatalf("miniredis at %s is still accepting connections after the owning subtest's cleanup ran; NewMemoryBackendForTest leaked the miniredis listener", addr)
	}
}
