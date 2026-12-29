package backends

// SET NX is not idempotent: a retry after a lost reply sees the caller's own
// write and reports "already claimed". dropReplyProxy reproduces the lost reply.

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dropReplyProxy relays one TCP connection and swallows the reply to the first
// chunk that contains trigger. Later matches relay, so a retry gets an answer.
type dropReplyProxy struct {
	ln      net.Listener
	target  string
	trigger []byte

	mu        sync.Mutex
	triggered bool
	dropNext  bool
}

func newDropReplyProxy(t *testing.T, target string, trigger []byte) *dropReplyProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	p := &dropReplyProxy{ln: ln, target: target, trigger: trigger}
	go p.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *dropReplyProxy) Addr() string { return p.ln.Addr().String() }

func (p *dropReplyProxy) acceptLoop() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(client)
	}
}

func (p *dropReplyProxy) handleConn(client net.Conn) {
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
				if !p.triggered && bytes.Contains(chunk, p.trigger) {
					p.triggered = true
					p.dropNext = true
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
				drop := p.dropNext
				p.dropNext = false
				p.mu.Unlock()

				if !drop {
					if _, werr := client.Write(buf[:n]); werr != nil {
						break
					}
				}
				// Swallow this chunk: the reply is lost.
			}
			if rerr != nil {
				break
			}
		}
		_ = client.Close()
	}()

	wg.Wait()
}

// A lost SET NX reply must give ErrSetNXAmbiguous, not (false, nil), and the key
// must exist: the claim landed.
func TestFIX17R2_RedisBackendSetNX_ReplyDropped_ReportsAmbiguousNotFalseClaim(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)

	proxy := newDropReplyProxy(t, mr.Addr(), []byte("NX"))

	config := DefaultRedisConfig(proxy.Addr())
	config.PoolSize = 1
	backend, err := NewRedisBackend(config)
	require.NoError(t, err)
	defer func() { _ = backend.Close() }()

	ctx := context.Background()
	key := "first-claim"

	claimed, setNXErr := backend.SetNX(ctx, key, []byte("v1"), time.Minute)

	assert.False(t, claimed, "an ambiguous SetNX outcome must not report claimed=true")
	require.Error(t, setNXErr, "a lost SET NX reply must surface as an error, not (false, nil) — nil reads as \"someone else already claimed it\"")
	assert.Same(t, ErrSetNXAmbiguous, setNXErr, "a lost SET NX reply must surface as the ambiguous sentinel specifically")

	// The write landed, so (false, nil) would be wrong.
	val, verr := mr.Get(config.RedisPrefix + key)
	require.NoError(t, verr)
	assert.Equal(t, "v1", val, "the SET NX must have actually applied in Redis despite the dropped reply")
}
