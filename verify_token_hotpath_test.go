package traefikoidc

import (
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// A cache hit returns before parseJWT: the token passes the cheap format checks but its body is
// not JSON.
func TestVerifyToken_CacheHitSkipsParse(t *testing.T) {
	tr := &TraefikOidc{
		logger:     NewLogger("error"),
		tokenCache: NewTokenCache(),
		// an unlimited limiter
		limiter: rate.NewLimiter(rate.Inf, 1),
	}
	tr.tokenVerifier = tr

	// Three segments with a non-JSON body: only the cache can accept it.
	junkToken := "header.bm90LWpzb24.signature" // base64(not-json) in the middle
	tr.tokenCache.Set(junkToken, map[string]interface{}{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"sub": "test",
	}, time.Hour)

	if err := tr.VerifyToken(junkToken); err != nil {
		t.Fatalf("expected cache-hit fast path to return nil, got: %v", err)
	}
}

// A cache miss still parses and verifies: a well-formed unverifiable token errors.
func TestVerifyToken_CacheMissStillParses(t *testing.T) {
	tr := &TraefikOidc{
		logger:     NewLogger("error"),
		tokenCache: NewTokenCache(),
		limiter:    rate.NewLimiter(rate.Inf, 1),
		// No tokenBlacklist or jwkCache: any non-nil error shows the cache check was passed.
	}
	tr.tokenVerifier = tr

	// real JWT structure, unverifiable
	rawToken := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature"

	if err := tr.VerifyToken(rawToken); err == nil {
		t.Fatal("expected an error past parseJWT for an unsigned token, got nil")
	}
}
