package traefikoidc

import (
	"strings"
	"testing"

	"github.com/gorilla/sessions"
)

// A chunked token whose trailing chunk is lost is rejected: token_total records the count.
func TestProcessChunkedTokenDetectsTrailingTruncation(t *testing.T) {
	cm := NewChunkManager(NewLogger(DefaultLogLevel))
	config := TokenConfig{
		Type:         "access",
		MinLength:    5,
		MaxLength:    100 * 1024,
		MaxChunks:    25,
		MaxChunkSize: maxCookieSize,
	}

	chunks := map[int]*sessions.Session{
		0: {Values: map[interface{}]interface{}{"token_chunk": "aaaa", "token_total": 3}},
		1: {Values: map[interface{}]interface{}{"token_chunk": "bbbb", "token_total": 3}},
	}

	res := cm.GetToken("", false, chunks, config)
	if res.Error == nil {
		t.Fatalf("expected truncation error when chunk count < stored total")
	}
	if !strings.Contains(res.Error.Error(), "chunk count mismatch") {
		t.Fatalf("expected chunk-count-mismatch error, got: %v", res.Error)
	}

	// A complete set assembles.
	full := map[int]*sessions.Session{
		0: {Values: map[interface{}]interface{}{"token_chunk": "aaaa", "token_total": 2}},
		1: {Values: map[interface{}]interface{}{"token_chunk": "bbbb", "token_total": 2}},
	}
	res2 := cm.GetToken("", false, full, config)
	if res2.Error != nil && strings.Contains(res2.Error.Error(), "chunk count mismatch") {
		t.Fatalf("complete chunk set should not report truncation: %v", res2.Error)
	}
}
