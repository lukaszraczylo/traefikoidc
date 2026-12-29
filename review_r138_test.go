package traefikoidc

import "testing"

// redactToken returns a short stable hash, never the token.
func TestRedactToken_ShortStableHash(t *testing.T) {
	tok := "a-very-long-access-token-value-that-must-not-be-logged"
	h := redactToken(tok)

	if len(h) != 8 {
		t.Fatalf("expected 8-hex-char hash, got %q (len %d)", h, len(h))
	}
	if h == tok {
		t.Fatalf("redactToken returned the raw token: %q", h)
	}

	if h2 := redactToken(tok); h2 != h {
		t.Fatalf("redactToken not deterministic: %q vs %q", h, h2)
	}

	if got := redactToken(""); got != "(empty)" {
		t.Fatalf("expected (empty) for empty token, got %q", got)
	}
}
