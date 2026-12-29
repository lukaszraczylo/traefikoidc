package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// getPublicKeyFresh does at most one upstream fetch per cooldown window per URL, so bogus
// signatures with a valid kid cannot amplify.
func TestGetPublicKeyFresh_RespectsForceRefreshCooldown(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	const kid = "cooldown-kid"

	var fetches int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fetches, 1)
		writeJWKS(t, w, kid, &key.PublicKey)
	}))
	defer srv.Close()

	cache := NewJWKCache()

	// The first refresh fetches and starts the cooldown.
	if _, err := cache.getPublicKeyFresh(context.Background(), srv.URL, kid, srv.Client()); err != nil {
		t.Fatalf("first refresh should fetch the key: %v", err)
	}

	// Within the cooldown the cached keyset is served.
	before := atomic.LoadInt32(&fetches)
	if _, err := cache.getPublicKeyFresh(context.Background(), srv.URL, kid, srv.Client()); err != nil {
		t.Fatalf("getPublicKeyFresh within cooldown should serve cached key: %v", err)
	}
	after := atomic.LoadInt32(&fetches)
	if after != before {
		t.Fatalf("getPublicKeyFresh within cooldown must not fetch upstream; got %d fetch(es)", after-before)
	}
}

func TestJoinBoundedClaimHeader(t *testing.T) {
	if got := joinBoundedClaimHeader([]string{"a", "b", "c"}); got != "a,b,c" {
		t.Fatalf("small list: got %q", got)
	}
	if got := joinBoundedClaimHeader([]string{"group-1"}); got != "group-1" {
		t.Fatalf("single value: got %q", got)
	}
	if got := joinBoundedClaimHeader(nil); got != "" {
		t.Fatalf("nil input: got %q", got)
	}
	// Many valid-sized entries are bounded to headerTemplateMaxLen.
	long := string(make([]byte, headerTemplateMaxLen/4)) // ~2KB each
	in := []string{long, long, long, long, long}
	got := joinBoundedClaimHeader(in)
	if len(got) > headerTemplateMaxLen {
		t.Fatalf("joined header length %d exceeds cap %d", len(got), headerTemplateMaxLen)
	}
	if got == "" || len(got) < len(long) {
		t.Fatalf("expected leading values to survive: got %d bytes", len(got))
	}
	// One value over the budget yields empty, so the header is dropped.
	huge := string(make([]byte, headerTemplateMaxLen+1))
	if got := joinBoundedClaimHeader([]string{huge}); got != "" {
		t.Fatalf("oversized single value must drop the header; got %d bytes", len(got))
	}
}
