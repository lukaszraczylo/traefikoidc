package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// ReturnToPool returns an in-use session exactly once.
func TestSession_ReturnToPool_ExactlyOnce(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	oidc := makeBearerOIDC(t, next)
	sm := oidc.sessionManager

	sd, err := sm.GetSession(httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	before := atomic.LoadInt64(&sm.activeSessions)

	sd.ReturnToPool()

	got := before - atomic.LoadInt64(&sm.activeSessions)
	if got != 1 {
		t.Fatalf("ReturnToPool returned the session %d times, want exactly 1 (leak or double-return)", got)
	}
}

// Re-auth after Clear must use a newly acquired session, since Clear returns the object to the
// pool.
func TestSession_ReauthAfterClear_BalancesPool(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	oidc := makeBearerOIDC(t, next)
	sm := oidc.sessionManager
	rw := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)

	start := atomic.LoadInt64(&sm.activeSessions)
	sd, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	// Clear pools sd, then acquire a new session and return it.
	if err := sd.Clear(req, rw); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	ns, gerr := sm.GetSession(req)
	if gerr != nil {
		t.Fatalf("re-acquire GetSession: %v", gerr)
	}
	ns.returnToPoolSafely()

	if end := atomic.LoadInt64(&sm.activeSessions); end != start {
		t.Fatalf("activeSessions changed by %d across clear+reacquire (start=%d end=%d)", end-start, start, end)
	}
}
