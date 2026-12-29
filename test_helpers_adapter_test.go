package traefikoidc

import (
	"net/http/httptest"
	"sync"
	"testing"
)

//nolint:unused // Kept for potential future use in integration tests

// testCleanup closes registered caches, servers and instances to prevent goroutine leaks.
type testCleanup struct {
	t       *testing.T
	caches  []CacheInterface
	servers []*httptest.Server
	oidcs   []*TraefikOidc
	mu      sync.Mutex
}

// newTestCleanup creates a new test cleanup helper that automatically registers cleanup
func newTestCleanup(t *testing.T) *testCleanup {
	tc := &testCleanup{
		t:       t,
		caches:  make([]CacheInterface, 0),
		servers: make([]*httptest.Server, 0),
		oidcs:   make([]*TraefikOidc, 0),
	}

	t.Cleanup(func() {
		tc.cleanupAll()
	})

	return tc
}

// addCache registers a cache for cleanup
func (tc *testCleanup) addCache(c CacheInterface) CacheInterface {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.caches = append(tc.caches, c)
	return c
}

func (tc *testCleanup) addTokenCache(c *TokenCache) *TokenCache {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	// The token cache is closed by the global manager.
	return c
}

// addOIDC registers a TraefikOidc instance for cleanup
//
//lint:ignore U1000 Kept for potential future use
func (tc *testCleanup) addOIDC(o *TraefikOidc) *TraefikOidc {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.oidcs = append(tc.oidcs, o)
	return o
}

func (tc *testCleanup) cleanupAll() {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	for _, c := range tc.caches {
		if c != nil {
			c.Close()
		}
	}

	for _, s := range tc.servers {
		if s != nil {
			s.Close()
		}
	}

	for _, o := range tc.oidcs {
		if o != nil {
			if o.tokenCache != nil && o.tokenCache.cache != nil {
				o.tokenCache.cache.Close()
			}
			if o.tokenBlacklist != nil {
				o.tokenBlacklist.Close()
			}
			o.Close()
		}
	}
}

//nolint:unused // Kept for potential future use in integration tests

//nolint:unused // Kept for potential future use in integration tests

//nolint:unused // Kept for potential future use in integration tests

// createTestSession creates a properly initialized SessionData for testing
func createTestSession() *SessionData {
	logger := newNoOpLogger()
	sessionManager, _ := NewSessionManager("test-encryption-key-32-characters", false, "", "", 0, logger)

	req := httptest.NewRequest("GET", "/", nil)

	session, _ := sessionManager.GetSession(req)
	return session
}

//nolint:unused // Kept for potential future use in integration tests
