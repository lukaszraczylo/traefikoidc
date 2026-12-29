package traefikoidc

import (
	"strings"
	"testing"

	"github.com/gorilla/sessions"
)

// The read limit matches the write path's 50 chunks, so a written token is readable.
func TestChunkManagerReadsWhatWritePathAllows(t *testing.T) {
	cm := NewChunkManager(NewLogger("error"))

	const n = 16                             // readable only with the 50-chunk limit
	payload := strings.Repeat("abcdefgh", 8) // 64 chars, > MinLength
	parts := splitIntoChunks(payload, len(payload)/n)

	chunks := make(map[int]*sessions.Session, n)
	for i := 0; i < n; i++ {
		chunks[i] = &sessions.Session{Values: map[interface{}]interface{}{
			"token_chunk": parts[i],
			"token_total": n,
		}}
	}

	res := cm.processChunkedToken(chunks, RefreshTokenConfig)
	if res.Error != nil {
		if strings.Contains(res.Error.Error(), "too many") || strings.Contains(res.Error.Error(), "max") {
			t.Fatalf("written token is unreadable: %v", res.Error)
		}
		// Any other error fails the round trip.
		t.Fatalf("unexpected reassembly error: %v", res.Error)
	}
	if res.Token != payload {
		t.Fatalf("round-trip mismatch: got %q, want %q", res.Token, payload)
	}
}
