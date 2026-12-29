package traefikoidc

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/gorilla/sessions"
)

// token_total is authoritative: stale higher-index chunks from a larger earlier token are dropped,
// while a short set is still an error.
func TestProcessChunkedTokenDropsStaleExcessChunks(t *testing.T) {
	cm := NewChunkManager(NewLogger(DefaultLogLevel))
	config := TokenConfig{
		Type:         "access",
		MinLength:    5,
		MaxLength:    100 * 1024,
		MaxChunks:    25,
		MaxChunkSize: maxCookieSize,
	}

	// token_total=2 with stale chunks 2 to 4.
	chunks := map[int]*sessions.Session{
		0: {Values: map[interface{}]interface{}{"token_chunk": "aaaa", "token_total": 2}},
		1: {Values: map[interface{}]interface{}{"token_chunk": "bbbb", "token_total": 2}},
		2: {Values: map[interface{}]interface{}{"token_chunk": "cccc"}},
		3: {Values: map[interface{}]interface{}{"token_chunk": "dddd"}},
		4: {Values: map[interface{}]interface{}{"token_chunk": "eeee"}},
	}

	res := cm.GetToken("", false, chunks, config)
	if res.Error != nil {
		t.Fatalf("stale excess chunks must be dropped, not fail: %v", res.Error)
	}
	if res.Token != "aaaabbbb" {
		t.Fatalf("expected reassembled token from the authoritative %d chunks, got %q", 2, res.Token)
	}
}

// azureNonceToken parses but cannot be verified (nonce header).
func azureNonceToken(exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","nonce":"abc"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp)))
	return header + "." + payload + ".sig"
}

// An unverifiable Azure access token without an ID token authenticates only while its exp is in
// the future.
func TestAzureRSUnverifiableToken_ExpiredRejected(t *testing.T) {
	tObj := &TraefikOidc{}

	past := &requestState{authenticated: true, accessToken: azureNonceToken(time.Now().Add(-time.Hour).Unix())}
	auth, refresh, reauth := tObj.validateAzureTokensRS(past)
	if auth {
		t.Fatalf("expired unverifiable Azure access token must not authenticate (auth=%v refresh=%v reauth=%v)", auth, refresh, reauth)
	}

	// Control: an unexpired one still authenticates.
	future := &requestState{authenticated: true, accessToken: azureNonceToken(time.Now().Add(time.Hour).Unix())}
	auth, _, _ = tObj.validateAzureTokensRS(future)
	if !auth {
		t.Fatalf("valid unverifiable Azure access token should still authenticate")
	}

	// An unparseable token fails closed.
	bad := &requestState{authenticated: true, accessToken: "not-a-jwt-at-all"}
	auth, _, _ = tObj.validateAzureTokensRS(bad)
	if auth {
		t.Fatalf("unparseable Azure access token must not authenticate")
	}

	// A missing or non-numeric exp fails closed.
	noexp := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	noExpToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","nonce":"abc"}`)) + "." + noexp + ".sig"
	noExpRS := &requestState{authenticated: true, accessToken: noExpToken}
	auth, _, _ = tObj.validateAzureTokensRS(noExpRS)
	if auth {
		t.Fatalf("unverifiable Azure access token with missing exp must not authenticate")
	}
}
