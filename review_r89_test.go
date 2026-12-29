package traefikoidc

import (
	"net/http"
	"testing"
)

// pathExcluded cleans the path first, so /public/../admin does not match the /public exclusion.
func TestR89ExcludedPathDotTraversal(t *testing.T) {
	// Legitimate matches still hold.
	if !pathExcluded("/public", "/public") {
		t.Error("exact match should be excluded")
	}
	if !pathExcluded("/public/page", "/public") {
		t.Error("sub-path should still be excluded")
	}
	if !pathExcluded("/public/./page", "/public") {
		t.Error("un-escaped ./ inside the excluded subtree should still be excluded")
	}

	// A traversal does not match.
	if pathExcluded("/public/../admin", "/public") {
		t.Error("excluded /public must not also cover /admin reached via ../ (auth bypass)")
	}
	if pathExcluded("/public/..", "/public") {
		t.Error("excluded /public must not cover root reached via ..")
	}
	if pathExcluded("/public/../", "/public") {
		t.Error("excluded /public must not cover the bare root reached via ../")
	}
	if pathExcluded("/public/x/../../admin", "/public") {
		t.Error("nested traversal must not escape the subtree into /admin")
	}
}

// Pooled clients apply the same zero-value timeout defaults as CreateHTTPClient.
func TestR89PooledClientAppliesDefaults(t *testing.T) {
	client := CreatePooledHTTPClient(HTTPClientConfig{})
	if client.Timeout == 0 {
		t.Error("pooled HTTP client must carry a default overall Timeout; zero = unbounded stall")
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("pooled client transport is %T, want *http.Transport", client.Transport)
	}
	if tr.ResponseHeaderTimeout == 0 {
		t.Error("pooled transport must carry a default ResponseHeaderTimeout; zero = unbounded stall")
	}
	if tr.IdleConnTimeout == 0 {
		t.Error("pooled transport must carry a default IdleConnTimeout")
	}
}
