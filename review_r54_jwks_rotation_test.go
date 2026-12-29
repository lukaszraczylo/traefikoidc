package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// After key rotation, an unknown kid triggers a bounded live refresh instead of serving the stale
// keyset for up to 1h.
func TestJWKSRotationPickedUpOnKidMiss(t *testing.T) {
	require := require.New(t)

	// keyA is the pre-rotation key, keyB the rotated one.
	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(err)
	keyB, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(err)

	// Serves kidA until the flag is set, then kidB.
	var rotated int32
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if atomic.LoadInt32(&rotated) == 1 {
			writeJWKS(t, w, "kidB", &keyB.PublicKey)
			return
		}
		writeJWKS(t, w, "kidA", &keyA.PublicKey)
	}))
	defer srv.Close()

	cache := NewJWKCache()

	// Seed the cache with the old keyset, without the kid-miss force path.
	_, err = cache.GetJWKS(context.Background(), srv.URL, http.DefaultClient)
	require.NoError(err)

	// The old kid resolves.
	_, err = cache.GetPublicKey(context.Background(), srv.URL, "kidA", http.DefaultClient)
	require.NoError(err, "pre-rotation kid should resolve")

	// Expire the force-refresh cooldown: rotation happens long after start.
	cache.forceMu.Lock()
	cache.lastForceRefresh[srv.URL] = time.Time{}
	cache.forceMu.Unlock()

	atomic.StoreInt32(&rotated, 1)

	// The new kid resolves now, not after the TTL.
	pub, err := cache.GetPublicKey(context.Background(), srv.URL, "kidB", http.DefaultClient)
	require.NoError(err, "post-rotation new kid must be picked up promptly")
	require.NotNil(pub)
	require.Equal(&keyB.PublicKey, pub, "resolved key must be the rotated key")
}

// The cooldown bounds live fetches for bogus kids, and a real rotation succeeds on the first
// request.
func TestJWKSRotationBoundRefetch(t *testing.T) {
	require := require.New(t)

	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(err)

	var fetches int32
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		atomic.AddInt32(&fetches, 1)
		writeJWKS(t, w, "kidA", &keyA.PublicKey)
	}))
	defer srv.Close()

	cache := NewJWKCache()

	// The first kid miss forces one live fetch.
	_, err = cache.GetPublicKey(context.Background(), srv.URL, "bogus1", http.DefaultClient)
	require.Error(err)

	time.Sleep(100 * time.Millisecond)
	// Exactly one fetch: no immediate second one.
	require.Equal(int32(1), atomic.LoadInt32(&fetches), "first request must make exactly one live fetch")

	// Within the cooldown another bogus kid gets one ungated pick-up fetch (lagging rotation), 2
	// in total.
	_, err = cache.GetPublicKey(context.Background(), srv.URL, "bogus2", http.DefaultClient)
	require.Error(err)

	time.Sleep(100 * time.Millisecond)
	require.Equal(int32(2), atomic.LoadInt32(&fetches), "within the cooldown window a new bogus kid costs exactly one ungated live fetch")
}
