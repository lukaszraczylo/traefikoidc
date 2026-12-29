package traefikoidc

import (
	"strings"
	"testing"
	"time"
)

// Callback log lines redact code and state from the URL and keep other query values.
func TestRedactCallbackURL(t *testing.T) {
	raw := "https://auth.example/callback?code=SECRETCODE123&state=coolstate&issuer=idp"
	got := redactCallbackURL(raw)

	for _, leaked := range []string{"SECRETCODE123", "coolstate"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("redactCallbackURL(%q) leaked %q in %q", raw, leaked, got)
		}
	}
	if !strings.Contains(got, "REDACTED") {
		t.Fatalf("redactCallbackURL(%q) = %q: expected redaction markers", raw, got)
	}
	if !strings.Contains(got, "issuer=idp") {
		t.Fatalf("redactCallbackURL(%q) dropped unrelated query param: %q", raw, got)
	}

	// Malformed input is returned unchanged.
	if s := redactCallbackURL("%zz"); s != "%zz" {
		t.Fatalf("malformed URL should pass through unchanged, got %q", s)
	}
}

// An expired token (reachable through clock-skew leeway) is not cached with a negative TTL.
func TestCacheVerifiedToken_ExpiredNotCached(t *testing.T) {
	ResetUniversalCacheManagerForTesting()

	tObj := &TraefikOidc{
		logger:         GetSingletonNoOpLogger(),
		tokenCache:     NewTokenCache(),
		tokenBlacklist: nil,
	}

	mgr := GetUniversalCacheManager(nil)
	store := mgr.GetTokenCache()

	expired := map[string]interface{}{
		"exp": float64(time.Now().Add(-time.Minute).Unix()),
		"jti": "r153-expired",
	}
	tObj.cacheVerifiedToken("r153-bearer-expired", expired)
	if n := store.Size(); n != 0 {
		t.Fatalf("expired token must not be cached under negative TTL, cache holds %d entries", n)
	}

	valid := map[string]interface{}{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"jti": "r153-valid",
	}
	tObj.cacheVerifiedToken("r153-bearer-valid", valid)
	if n := store.Size(); n == 0 {
		t.Fatal("still-valid token should be cached")
	}

	ResetUniversalCacheManagerForTesting()
}
