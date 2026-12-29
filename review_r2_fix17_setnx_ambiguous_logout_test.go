package traefikoidc

// ErrSetNXAmbiguous (reply lost) means this call's write may be in Redis, so the logout token is
// accepted: a Get fallback would see its own key and report a replay.

import (
	"sync"
	"testing"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ambiguousFirstClaimCache applies the claim but returns ErrSetNXAmbiguous.
type ambiguousFirstClaimCache struct {
	mu       sync.Mutex
	data     map[string]interface{}
	getCalls int
}

func (c *ambiguousFirstClaimCache) SetIfAbsent(key string, value interface{}, _ time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data == nil {
		c.data = make(map[string]interface{})
	}
	if _, exists := c.data[key]; !exists {
		c.data[key] = value
	}
	return false, backends.ErrSetNXAmbiguous
}

func (c *ambiguousFirstClaimCache) Get(key string) (interface{}, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.getCalls++
	v, ok := c.data[key]
	return v, ok
}

func (c *ambiguousFirstClaimCache) Set(key string, value interface{}, _ time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data == nil {
		c.data = make(map[string]interface{})
	}
	c.data[key] = value
}

func (c *ambiguousFirstClaimCache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
}
func (c *ambiguousFirstClaimCache) SetMaxSize(int)                   {}
func (c *ambiguousFirstClaimCache) Size() int                        { return 0 }
func (c *ambiguousFirstClaimCache) Clear()                           {}
func (c *ambiguousFirstClaimCache) Cleanup()                         {}
func (c *ambiguousFirstClaimCache) Close()                           {}
func (c *ambiguousFirstClaimCache) GetStats() map[string]interface{} { return nil }

// The ambiguous result is accepted without the Get fallback.
func TestFIX17R2_CheckAndMarkLogoutJTIProcessed_AmbiguousSetNX_AcceptsWithoutGetFallback(t *testing.T) {
	cache := &ambiguousFirstClaimCache{}
	oidc := &TraefikOidc{
		logger:                   NewLogger("error"),
		sessionInvalidationCache: cache,
	}

	err := oidc.checkAndMarkLogoutJTIProcessed("fix17-r2-ambiguous-jti", time.Now().Unix())

	require.NoError(t, err, "an ambiguous SetNX outcome must be accepted, not rejected as a replay")
	assert.Equal(t, 0, cache.getCalls, "the Get+Set fallback must not run for an ambiguous SetNX result — it would see this call's own possible write and misreport a first-ever token as a replay")
}
