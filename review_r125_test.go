package traefikoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testHeaderWriter snapshots headers at WriteHeader, since later changes never reach the wire.
type testHeaderWriter struct {
	status       http.Header
	headerAtCode http.Header
	code         int
}

func (w *testHeaderWriter) Header() http.Header         { return w.status }
func (w *testHeaderWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *testHeaderWriter) WriteHeader(code int) {
	w.code = code
	w.headerAtCode = w.status.Clone()
}

// writeBearerError must set Cache-Control: no-store before WriteHeader, or a 429 can be cached.
func TestWriteBearerError_SetsCacheControlBeforeWriteHeader(t *testing.T) {
	w := &testHeaderWriter{status: http.Header{}}
	tObj := &TraefikOidc{}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api", nil)

	tObj.writeBearerError(w, req, newBearerError(bearerErrForbidden, "denied"))

	if w.code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", w.code, http.StatusForbidden)
	}
	if got := w.headerAtCode.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control at WriteHeader = %q, want \"no-store\" (header set after WriteHeader is never sent)", got)
	}
}

// The read path must accept any opaque token size the write path accepts (config.MaxLength), not
// cap at 8KB.
func TestChunkManager_OpaqueTokenAbove8KReadable(t *testing.T) {
	cm := &ChunkManager{}
	// above 8KB, below AccessTokenConfig.MaxLength (100KB)
	token := strings.Repeat("A", 9*1024)
	if err := cm.validateTokenSize(token, AccessTokenConfig); err != nil {
		t.Fatalf("opaque token of %d bytes (within write MaxLength) must be readable, got: %v", len(token), err)
	}
}

// Cleanup resets clientCount and leaves the pool reusable with a working cleaner.
func TestSharedTransportPool_CleanupResetsCountAndStaysUsable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &SharedTransportPool{
		ctx:        ctx,
		cancel:     cancel,
		transports: map[string]*sharedTransport{},
		maxConns:   20,
		maxClients: 5,
	}

	cfg1 := HTTPClientConfig{DialTimeout: time.Second}
	cfg2 := HTTPClientConfig{DialTimeout: 2 * time.Second}
	_ = p.GetOrCreateTransport(cfg1)
	_ = p.GetOrCreateTransport(cfg2)
	if got := atomic.LoadInt32(&p.clientCount); got != 2 {
		t.Fatalf("clientCount before cleanup = %d, want 2", got)
	}

	p.Cleanup()
	if got := atomic.LoadInt32(&p.clientCount); got != 0 {
		t.Fatalf("clientCount after Cleanup = %d, want 0 (pool must be reusable at full capacity)", got)
	}

	if tr := p.GetOrCreateTransport(cfg2); tr == nil {
		t.Fatal("pool must remain usable after Cleanup")
	}
}
