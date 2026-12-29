package traefikoidc

import (
	cryptorand "crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"testing"
)

// SetAccessToken must not delete the previous chunked token before the new one's chunks are
// validated: a new token needing more than 50 chunks aborts.
func TestR170_PreservesChunkedOldAccessTokenOnNewTooLarge(t *testing.T) {
	sm, err := NewSessionManager("test-encryption-key-32-characters", false, "", "", 0, NewLogger("error"))
	if err != nil {
		t.Fatalf("session manager: %v", err)
	}
	req := httptest.NewRequest("GET", "/", nil)
	sess, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	t.Cleanup(sess.returnToPoolSafely)

	// About 30KB: chunked, under the 50-chunk cap.
	oldRaw := make([]byte, 30*1024)
	if _, err := cryptorand.Read(oldRaw); err != nil {
		t.Fatal(err)
	}
	oldToken := base64.StdEncoding.EncodeToString(oldRaw)

	sess.SetAccessToken(oldToken)
	if got := sess.GetAccessToken(); got != oldToken {
		t.Fatalf("precondition: chunked old token must be retrievable, got len %d (want %d)", len(got), len(oldToken))
	}
	if len(sess.accessTokenChunks) == 0 {
		t.Fatal("precondition: old access token should be stored as chunks")
	}

	// Compresses to between 70KB and the 100KB cap, so it needs more than 50 chunks.
	newRaw := make([]byte, 60*1024)
	if _, err := cryptorand.Read(newRaw); err != nil {
		t.Fatal(err)
	}
	bigToken := base64.StdEncoding.EncodeToString(newRaw)

	sess.SetAccessToken(bigToken)

	if got := sess.GetAccessToken(); got != oldToken {
		t.Fatalf("previous chunked access token must be preserved when storing a new oversized token fails, got len %d (want %d)", len(got), len(oldToken))
	}
}
