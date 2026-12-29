package traefikoidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A serializing backend returns the cached refresh result as a map; lookupCachedRefreshResult must
// decode it to *TokenResponse, or cross-replica coalescing is inert.
func TestR159_RefreshResultDedupAcrossSerializingCache(t *testing.T) {
	tObj := &TraefikOidc{
		refreshResultCache: &serializingCache{m: map[string]interface{}{}},
		refreshSealKey:     deriveRefreshSealKey("0123456789abcdef0123456789abcdef"),
	}

	tObj.cacheRefreshResult("session-1", &TokenResponse{
		AccessToken:  "at-1",
		RefreshToken: "rt-rotated",
	})

	tr, ok := tObj.lookupCachedRefreshResult("session-1")
	if !ok || tr == nil {
		t.Fatal("refresh result dedup must survive a serializing backend; lookup returned nothing")
	}
	if tr.AccessToken != "at-1" || tr.RefreshToken != "rt-rotated" {
		t.Fatalf("dedup round-trip corrupted the token; got %+v", tr)
	}
}

// With requireTokenIntrospection, an opaque bearer token is introspected, not rejected by the JWT
// shape check.
func TestR159_BearerOpaqueTokenIntrospectedWhenRequired(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"active":     true,
			"sub":        "opaque-user",
			"token_type": "Bearer",
			// audience == clientID here, so client_id (or aud) must match.
			"client_id": "https://api.example.com",
			// iat is required: maxTokenAge is 24h.
			"iat": time.Now().Unix(),
		})
	}))
	defer ts.Close()

	var nextCalled atomic.Bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	oidc := makeBearerOIDC(t, next)
	oidc.requireTokenIntrospection = true
	// allowOpaqueTokens is also required.
	oidc.allowOpaqueTokens = true
	oidc.introspectionURL = ts.URL
	oidc.httpClient = ts.Client()
	oidc.clientSecret = "secret"

	req := httptest.NewRequest("GET", "/api/x", nil)
	req.Header.Set("Authorization", "Bearer opaque-token-with-no-dots")
	rw := httptest.NewRecorder()
	oidc.ServeHTTP(rw, req)

	if !nextCalled.Load() {
		t.Fatalf("opaque token must be introspected and forwarded when requireTokenIntrospection is set; status=%d body=%q", rw.Code, rw.Body.String())
	}
}
