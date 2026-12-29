package traefikoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A JWKS over 1 MiB is rejected, not truncated into a partial keyset.
func TestFetchJWKSOversizeResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Over the limit with a valid JSON opener, so only the size guard rejects it.
		body := `{"keys":[` + strings.Repeat("{}", (1<<20)/2) + `]}`
		w.Write([]byte(body))
	}))
	defer server.Close()

	cache := NewJWKCache()
	jwks, err := cache.GetJWKS(context.Background(), server.URL, http.DefaultClient)
	require.Error(t, err, "oversized JWKS must be rejected")
	require.Nil(t, jwks)
	require.Contains(t, err.Error(), "1 MiB")
}

func waitForHealthTaskRunning(t *testing.T, want bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if GetResourceManager().IsTaskRunning("graceful-degradation-health-check") == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("health task running state != %v", want)
}

func waitForGdInstances(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gdInstances.RLock()
		n := len(gdInstances.set)
		gdInstances.RUnlock()
		if n >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	gdInstances.RLock()
	n := len(gdInstances.set)
	gdInstances.RUnlock()
	t.Fatalf("gd instances wanted %d got %d", want, n)
}

// Configs that differ only in a transport setting get distinct transports.
func TestConfigKeySeparatesBehaviorDifferingConfigs(t *testing.T) {
	pool := &SharedTransportPool{
		transports:  make(map[string]*sharedTransport),
		maxConns:    20,
		maxClients:  5,
		clientCount: 0,
		ctx:         context.Background(),
	}

	a := DefaultHTTPClientConfig()
	b := a
	b.DisableCompression = !a.DisableCompression

	require.NotEqual(t, pool.configKey(a), pool.configKey(b),
		"configs differing only in DisableCompression must have distinct keys")

	ta := pool.GetOrCreateTransport(a)
	tb := pool.GetOrCreateTransport(b)
	require.NotEqual(t, ta, tb, "behaviorally different configs must not share a transport")

	// The same config reuses its transport.
	ta2 := pool.GetOrCreateTransport(a)
	require.Equal(t, ta, ta2, "identical config reuses its transport")
}

// A stopped singleton task is restartable: re-registration replaces it, since Start is
// once-guarded.
func TestRegisterBackgroundTaskRestartsAfterStop(t *testing.T) {
	rm := &ResourceManager{
		tasks:  map[string]*BackgroundTask{},
		logger: GetSingletonNoOpLogger(),
	}
	const name = "restart-test-task"
	var calls int32
	register := func() {
		t.Helper()
		require.NoError(t, rm.RegisterBackgroundTask(name, time.Hour, func() {
			atomic.AddInt32(&calls, 1)
		}))
	}

	register()
	require.NoError(t, rm.StartBackgroundTask(name))
	require.True(t, rm.IsTaskRunning(name))

	require.NoError(t, rm.StopBackgroundTask(name))
	require.False(t, rm.IsTaskRunning(name))

	// Re-registration restarts it.
	register()
	require.NoError(t, rm.StartBackgroundTask(name))
	require.True(t, rm.IsTaskRunning(name), "re-registered singleton task must be restartable after stop")

	require.NoError(t, rm.StopBackgroundTask(name))
}

func TestSharedHealthTaskSurvivesOtherInstanceClose(t *testing.T) {
	resetGdInstancesForTest()

	cfg := DefaultGracefulDegradationConfig()
	cfg.HealthCheckInterval = time.Hour // keep the task from churning

	gd1 := NewGracefulDegradation(cfg, GetSingletonNoOpLogger())
	gd2 := NewGracefulDegradation(cfg, GetSingletonNoOpLogger())
	defer gd2.Close()

	waitForHealthTaskRunning(t, true)
	waitForGdInstances(t, 2)

	gd1.Close()
	waitForHealthTaskRunning(t, true)

	gd2.Close()
	waitForHealthTaskRunning(t, false)
}

// The shared health task runs checks of every live instance.
func TestSharedHealthTaskReachesAllInstances(t *testing.T) {
	resetGdInstancesForTest()

	cfg := DefaultGracefulDegradationConfig()
	cfg.HealthCheckInterval = time.Hour

	gd1 := NewGracefulDegradation(cfg, GetSingletonNoOpLogger())
	gd2 := NewGracefulDegradation(cfg, GetSingletonNoOpLogger())
	defer gd1.Close()
	defer gd2.Close()

	waitForGdInstances(t, 2)
	waitForHealthTaskRunning(t, true)

	var called atomic.Bool
	gd2.RegisterHealthCheck("svc-on-instance-2", func() bool {
		called.Store(true)
		return true
	})

	globalPerformHealthChecks()
	require.True(t, called.Load(),
		"a health check registered on the second instance must be exercised by the shared task")
}
