package traefikoidc

import (
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// isUnderMemoryPressure must compare the current heap with the coordinator's own
// MemoryPressureThresholdMB, not the global monitor's alert level.
func TestRefreshCoordinator_IsUnderMemoryPressureUsesOwnThreshold(t *testing.T) {
	// Pin the global monitor to a 3MB heap: its cached snapshot varies under -shuffle.
	mm := GetGlobalMemoryMonitor()
	mm.mu.Lock()
	old := mm.lastStats
	mm.lastStats = &MemoryStats{HeapAllocBytes: 3 * (1 << 20)}
	mm.mu.Unlock()
	t.Cleanup(func() {
		mm.mu.Lock()
		mm.lastStats = old
		mm.mu.Unlock()
	})

	// 3MB heap exceeds a 1MB threshold.
	cfg := DefaultRefreshCoordinatorConfig()
	cfg.MemoryPressureThresholdMB = 1
	rc := NewRefreshCoordinator(cfg, GetSingletonNoOpLogger())
	if !rc.isUnderMemoryPressure() {
		t.Fatal("coordinator with a 1MB threshold must report under memory pressure for a 3MB heap")
	}

	// A 1TB threshold is never exceeded.
	cfg2 := DefaultRefreshCoordinatorConfig()
	cfg2.MemoryPressureThresholdMB = 1 << 20 // 1TB
	rc2 := NewRefreshCoordinator(cfg2, GetSingletonNoOpLogger())
	if rc2.isUnderMemoryPressure() {
		t.Fatal("coordinator with a ~1TB threshold must not report under memory pressure")
	}
}

// RegisterBackgroundTask must replace a task whose Start was refused (startRefused, set by the
// circuit breaker or concurrency limit), or the singleton stays dead. A merely pending task
// (started==0, stopped==0) is kept.
func TestRegisterBackgroundTask_ReplacesNeverStartedTask(t *testing.T) {
	rm := &ResourceManager{
		tasks:  map[string]*BackgroundTask{},
		logger: GetSingletonNoOpLogger(),
	}
	const name = "replace-never-started"

	// Start was refused (startRefused=1), so re-registering replaces it.
	dead := NewBackgroundTask(name, time.Hour, func() {}, rm.logger, &rm.wg)
	atomic.StoreInt32(&dead.started, 0)
	atomic.StoreInt32(&dead.stopped, 0)
	atomic.StoreInt32(&dead.startRefused, 1)
	rm.tasks[name] = dead

	if err := rm.RegisterBackgroundTask(name, time.Hour, func() {}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if rm.tasks[name] == dead {
		t.Fatal("a never-started task (started==0, stopped==0) must be REPLACED, otherwise Start is a permanent no-op")
	}

	// A running task is kept.
	running := NewBackgroundTask("running", time.Hour, func() {}, rm.logger, &rm.wg)
	atomic.StoreInt32(&running.started, 1)
	atomic.StoreInt32(&running.stopped, 0)
	rm.tasks["running"] = running

	if err := rm.RegisterBackgroundTask("running", time.Hour, func() {}); err != nil {
		t.Fatalf("register running: %v", err)
	}
	if rm.tasks["running"] != running {
		t.Fatal("an actively running task must be kept (idempotent re-registration)")
	}
}

// SetAccessToken must not clear the old token before the new one's chunks are validated: on an
// abort (more than 50 chunks) the previous token survives.
func TestSetAccessToken_PreservesOldTokenOnChunkAbort(t *testing.T) {
	sm, err := NewSessionManager("test-encryption-key-32-characters", false, "", "", 0, NewLogger("error"))
	if err != nil {
		t.Fatalf("session manager: %v", err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	sess, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	t.Cleanup(sess.returnToPoolSafely)

	const small = "smallaccesstokenvaluevaluevalue"
	sess.SetAccessToken(small)
	if got := sess.GetAccessToken(); got != small {
		t.Fatalf("precondition: small token must be retrievable, got %q", got)
	}

	// Incompressible: compresses to between 50*maxCookieSize (70KB) and the 100KB cap, so it needs
	// more than 50 chunks.
	blob := make([]byte, 60*1024)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	bigToken := base64.StdEncoding.EncodeToString(blob)

	sess.SetAccessToken(bigToken)

	if got := sess.GetAccessToken(); got != small {
		t.Fatalf("old access token must be preserved when storing a new oversized token fails, got %q", got)
	}
}
