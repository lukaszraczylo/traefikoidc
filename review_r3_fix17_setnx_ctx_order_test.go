package traefikoidc

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A SET NX whose reply is lost must report ErrSetNXAmbiguous, not the context error, although both
// 500ms deadlines expire together. dropReplyProxyR3 drops only the SET NX reply.
// delayedSetNXBackend sleeps first so ctx expires well before the read times out.
type dropReplyProxyR3 struct {
	ln     net.Listener
	target string

	mu         sync.Mutex
	nxSeen     bool
	dropNextNX bool
}

func newDropReplyProxyR3(t *testing.T, target string) *dropReplyProxyR3 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	p := &dropReplyProxyR3{ln: ln, target: target}
	go p.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *dropReplyProxyR3) Addr() string { return p.ln.Addr().String() }

func (p *dropReplyProxyR3) acceptLoop() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(client)
	}
}

func (p *dropReplyProxyR3) handleConn(client net.Conn) {
	server, err := net.Dial("tcp", p.target)
	if err != nil {
		_ = client.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, rerr := client.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				p.mu.Lock()
				if !p.nxSeen && bytes.Contains(chunk, []byte("NX")) {
					p.nxSeen = true
					p.dropNextNX = true
				}
				p.mu.Unlock()
				if _, werr := server.Write(chunk); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = server.Close()
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, rerr := server.Read(buf)
			if n > 0 {
				p.mu.Lock()
				drop := p.dropNextNX
				p.dropNextNX = false
				p.mu.Unlock()

				if !drop {
					if _, werr := client.Write(buf[:n]); werr != nil {
						break
					}
				}
				// swallow the chunk: lost reply
			}
			if rerr != nil {
				break
			}
		}
		_ = client.Close()
	}()

	wg.Wait()
}

// setNXStartDelayR3 leaves enough of the 500ms budget for the write, and margin over scheduling
// jitter.
const setNXStartDelayR3 = 450 * time.Millisecond

// delayedSetNXBackend delays only SetNX on a real RedisBackend.
type delayedSetNXBackend struct {
	*backends.RedisBackend
}

func (d *delayedSetNXBackend) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	time.Sleep(setNXStartDelayR3)
	return d.RedisBackend.SetNX(ctx, key, value, ttl)
}

// A fresh miniredis behind the drop proxy.
func newFIX17R3DelayedBackendBehindProxy(t *testing.T) (*delayedSetNXBackend, *miniredis.Miniredis) {
	t.Helper()

	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	proxy := newDropReplyProxyR3(t, mr.Addr())

	config := backends.DefaultRedisConfig(proxy.Addr())
	config.PoolSize = 2
	backend, err := backends.NewRedisBackend(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })

	return &delayedSetNXBackend{RedisBackend: backend}, mr
}

// A lost reply surfaces ErrSetNXAmbiguous, not context.DeadlineExceeded.
func TestFIX17R3_UniversalCacheSetIfAbsent_ReplyDropped_ReturnsAmbiguousErr(t *testing.T) {
	backend, mr := newFIX17R3DelayedBackendBehindProxy(t)

	cache := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, backend)
	t.Cleanup(func() { _ = cache.Close() })

	claimed, err := cache.SetIfAbsent("r3-ambiguous-key", "v1", time.Minute)

	assert.False(t, claimed, "an ambiguous SetIfAbsent outcome must not report claimed=true")
	require.Error(t, err)
	assert.True(t, err == backends.ErrSetNXAmbiguous, //nolint:staticcheck // intentional == comparison: callers must compare this sentinel with ==, never errors.Is/As, which break under yaegi v0.16.1
		"a lost SET NX reply must surface as backends.ErrSetNXAmbiguous, not %v (e.g. context.DeadlineExceeded)", err)
	assert.NotEmpty(t, mr.Keys(), "the SET NX must have actually reached Redis despite the dropped reply — this is what makes the ambiguity real rather than a plain failure")
}

// A first-ever logout jti whose SET NX reply is lost is not rejected as a replay.
func TestFIX17R3_CheckAndMarkLogoutJTIProcessed_ReplyDropped_FirstEverJTIAccepted(t *testing.T) {
	backend, _ := newFIX17R3DelayedBackendBehindProxy(t)

	wrapper := &CacheInterfaceWrapper{cache: NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:            CacheTypeSession,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}, backend)}
	t.Cleanup(wrapper.Close)

	oidc := &TraefikOidc{
		logger:                   NewLogger("error"),
		sessionInvalidationCache: wrapper,
	}

	err := oidc.checkAndMarkLogoutJTIProcessed("r3-first-ever-jti", time.Now().Unix())

	assert.NoError(t, err, "a first-ever jti must be accepted even when its SET NX reply is lost, not rejected as a replay")
}
