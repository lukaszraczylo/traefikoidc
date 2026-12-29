package traefikoidc

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/gorilla/sessions"
)

// Each chunk has its own MAC, but an authentic mix of chunks from two writes would reassemble
// silently. A SHA-256 of the whole string on every chunk detects it; old sessions without it are
// accepted.
func TestR188_ChunkIntegrityDetectsMixedChunks(t *testing.T) {
	cm := NewChunkManager(NewLogger(DefaultLogLevel))
	config := TokenConfig{
		Type:         "access",
		MinLength:    5,
		MaxLength:    100 * 1024,
		MaxChunks:    25,
		MaxChunkSize: maxCookieSize,
	}

	// Chunk 0's integrity value belongs to a different string: a mixed set with matching count.
	chunks := map[int]*sessions.Session{
		0: {Values: map[interface{}]interface{}{
			"token_chunk":     "aaa",
			"token_total":     2,
			"chunk_integrity": fmt.Sprintf("%x", sha256.Sum256([]byte("different-set"))),
		}},
		1: {Values: map[interface{}]interface{}{
			"token_chunk": "bbb",
			"token_total": 2,
		}},
	}

	res := cm.GetToken("", false, chunks, config)
	if res.Error == nil {
		t.Fatalf("mixed chunk set must be rejected by chunk-integrity check; got token %q (old code returned it)", res.Token)
	}
}

// A consistent set assembles.
func TestR188_ChunkIntegrityValidSetStillSucceeds(t *testing.T) {
	cm := NewChunkManager(NewLogger(DefaultLogLevel))
	config := TokenConfig{
		Type:         "access",
		MinLength:    5,
		MaxLength:    100 * 1024,
		MaxChunks:    25,
		MaxChunkSize: maxCookieSize,
	}

	chunks := map[int]*sessions.Session{
		0: {Values: map[interface{}]interface{}{
			"token_chunk":     "aaa",
			"token_total":     2,
			"chunk_integrity": fmt.Sprintf("%x", sha256.Sum256([]byte("aaabbb"))),
		}},
		1: {Values: map[interface{}]interface{}{
			"token_chunk": "bbb",
			"token_total": 2,
		}},
	}

	res := cm.GetToken("", false, chunks, config)
	if res.Error != nil {
		t.Fatalf("valid coherent chunk set must assemble; got error: %v", res.Error)
	}
	if res.Token != "aaabbb" {
		t.Fatalf("expected reassembled token %q, got %q", "aaabbb", res.Token)
	}
}
