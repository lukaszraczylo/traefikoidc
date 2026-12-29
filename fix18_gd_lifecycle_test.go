package traefikoidc

import (
	"context"
	"testing"
	"time"
)

// The plugin creates two GracefulDegradation instances (errorRecoveryManager and the one inside
// tokenResilienceManager). Close must close both, or one leaks in gdInstances and the shared
// health-check task never stops. The test asserts on the delta, since other tests may leave
// instances registered.
func TestFix18_ClosingBothManagersEmptiesGDInstances(t *testing.T) {
	logger := GetSingletonNoOpLogger()

	before := gdInstancesLen()

	erm := NewErrorRecoveryManager(logger)
	trm := NewTokenResilienceManager(DefaultTokenResilienceConfig(), logger)

	afterNew := gdInstancesLen()
	if afterNew != before+2 {
		t.Fatalf("precondition: wiring one plugin instance must create exactly 2 GracefulDegradation instances (one direct, one nested in TokenResilienceManager); got delta %d", afterNew-before)
	}

	// Wait for each async health-check goroutine to settle, so Close takes the stop-by-name path
	// deterministically.
	waitForHealthRoutineSettled(t, erm.gracefulDegradation)
	waitForHealthRoutineSettled(t, trm.errorRecoveryManager.gracefulDegradation)

	// Close both gd instances.
	erm.Close()
	trm.Close()

	afterClose := gdInstancesLen()
	if afterClose != before {
		t.Fatalf("gdInstances leaked %d entries after closing every gd this wiring created (afterClose delta=%d, want 0) — TokenResilienceManager's own GracefulDegradation was never closed", afterClose-before, afterClose-before)
	}

	// The health-check task is process-global, so assert it stopped only when this test was the
	// sole registrant.
	if before == 0 && GetResourceManager().IsTaskRunning("graceful-degradation-health-check") {
		t.Fatal("graceful-degradation-health-check task must stop once gdInstances is empty (last-instance stop gate)")
	}
}

// The real (*TraefikOidc).Close() must close both managers; calling erm.Close() and trm.Close()
// directly would not catch a skipped one.
func TestFix18_TraefikOidcCloseEmptiesGDInstances(t *testing.T) {
	logger := GetSingletonNoOpLogger()
	before := gdInstancesLen()

	oidc := &TraefikOidc{logger: logger}
	oidc.errorRecoveryManager = NewErrorRecoveryManager(logger)
	oidc.tokenResilienceManager = NewTokenResilienceManager(DefaultTokenResilienceConfig(), logger)

	afterNew := gdInstancesLen()
	if afterNew != before+2 {
		t.Fatalf("precondition: wiring one plugin instance must create exactly 2 GracefulDegradation instances; got delta %d", afterNew-before)
	}

	waitForHealthRoutineSettled(t, oidc.errorRecoveryManager.gracefulDegradation)
	waitForHealthRoutineSettled(t, oidc.tokenResilienceManager.errorRecoveryManager.gracefulDegradation)

	// A sentinel keeps this Close() from being the last: the last one stops process-global
	// singletons that other tests still use.
	registerLiveInstance()
	t.Cleanup(func() { unregisterLiveInstance() })

	// New() registers each instance before Close() unregisters it; without this the process-global
	// liveInstanceCount goes negative for later tests.
	registerLiveInstance()

	if err := oidc.Close(); err != nil {
		t.Fatalf("Close returned an error: %v", err)
	}

	after := gdInstancesLen()
	if after != before {
		t.Fatalf("gdInstances leaked %d entries after TraefikOidc.Close (delta=%d, want 0) — Close must close both t.errorRecoveryManager and t.tokenResilienceManager", after-before, after-before)
	}
}

// Close() right after NewGracefulDegradation, before its health-check goroutine runs, must not let
// that goroutine re-register the closed instance.
func TestFix18_CloseImmediatelyAfterNewDoesNotReRegister(t *testing.T) {
	t.Cleanup(snapshotAndClearGdInstancesForTest())

	cfg := DefaultGracefulDegradationConfig()
	gd := NewGracefulDegradation(cfg, GetSingletonNoOpLogger())
	gd.Close()

	// Give the goroutine time to run.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		gdInstances.RLock()
		n := len(gdInstances.set)
		gdInstances.RUnlock()
		if n != 0 {
			t.Fatalf("closed instance was re-registered: gdInstances has %d entries, want 0", n)
		}
		time.Sleep(time.Millisecond)
	}
}

// NewWithContext must close both managers when a later validation step fails (here an invalid
// private_key_jwt key).
func TestFix18_NewWithContextClosesManagersOnEarlyError(t *testing.T) {
	before := gdInstancesLen()

	cfg := &Config{
		ProviderURL:               "https://accounts.google.com",
		ClientID:                  "test-client",
		ClientSecret:              "test-secret",
		CallbackURL:               "/callback",
		SessionEncryptionKey:      "this-is-a-valid-session-key-32b!",
		RateLimit:                 100,
		ClientAuthMethod:          "private_key_jwt",
		ClientAssertionKeyID:      "test-kid",
		ClientAssertionPrivateKey: "-----BEGIN PRIVATE KEY-----\nnot-valid-base64-content!!!\n-----END PRIVATE KEY-----\n",
	}

	plugin, err := NewWithContext(context.Background(), cfg, nil, "fix18-bad-key")
	if err == nil {
		if plugin != nil {
			plugin.Close()
		}
		t.Fatal("expected NewWithContext to fail on an invalid private_key_jwt key")
	}
	if plugin != nil {
		t.Fatal("NewWithContext must return a nil instance on error")
	}

	after := gdInstancesLen()
	if after != before {
		t.Fatalf("NewWithContext's error path leaked %d GracefulDegradation instance(s) in gdInstances (before=%d after=%d) — the errorRecoveryManager and tokenResilienceManager created just before the failure were never closed", after-before, before, after)
	}
}

// healthRoutineSettled reports that startHealthCheckRoutine made its one-time decision: a task
// assigned, or stopChan already closed.
func (gd *GracefulDegradation) healthRoutineSettled() bool {
	gd.mutex.RLock()
	defer gd.mutex.RUnlock()

	if gd.healthCheckTask != nil {
		return true
	}

	select {
	case <-gd.stopChan:
		return true
	default:
		return false
	}
}

// waitForHealthRoutineSettled polls until it has.
func waitForHealthRoutineSettled(t *testing.T, gd *GracefulDegradation) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if gd.healthRoutineSettled() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("health-check goroutine did not settle (task assigned or instance already closed) in time")
}

// gdInstancesLen reads len(gdInstances.set) under its lock.
func gdInstancesLen() int {
	gdInstances.RLock()
	defer gdInstances.RUnlock()
	return len(gdInstances.set)
}

// snapshotAndClearGdInstancesForTest empties gdInstances and returns a restore func for t.Cleanup,
// so instances other tests registered are not lost.
func snapshotAndClearGdInstancesForTest() func() {
	gdInstances.Lock()
	saved := gdInstances.set
	gdInstances.set = make(map[*GracefulDegradation]struct{})
	gdInstances.Unlock()

	return func() {
		gdInstances.Lock()
		gdInstances.set = saved
		gdInstances.Unlock()
	}
}
