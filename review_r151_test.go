package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A refresh document that omits jwks_uri, authorization or token keeps the previous values.
func TestUpdateMetadataEndpoints_PreservesEndpointsOnEmpty(t *testing.T) {
	tObj := &TraefikOidc{
		logger:      GetSingletonNoOpLogger(),
		providerURL: "https://provider.example.com",
		jwksURL:     "https://provider.example.com/jwks",
		authURL:     "https://provider.example.com/auth",
		tokenURL:    "https://provider.example.com/token",
	}

	tObj.updateMetadataEndpoints(&ProviderMetadata{}) // all endpoints empty

	if tObj.jwksURL != "https://provider.example.com/jwks" {
		t.Fatalf("jwksURL must be preserved when discovery is empty, got %q", tObj.jwksURL)
	}
	if tObj.authURL != "https://provider.example.com/auth" {
		t.Fatalf("authURL must be preserved when discovery is empty, got %q", tObj.authURL)
	}
	if tObj.tokenURL != "https://provider.example.com/token" {
		t.Fatalf("tokenURL must be preserved when discovery is empty, got %q", tObj.tokenURL)
	}
}

// Discovery may put token and revocation endpoints on a different host than the provider (Google
// does). SSRF validation is the gate.
func TestUpdateMetadataEndpoints_PinsTokenRevocationToProvider(t *testing.T) {
	// Split-host endpoints are accepted.
	tObj := &TraefikOidc{
		logger:      GetSingletonNoOpLogger(),
		providerURL: "https://provider.example.com",
	}

	tObj.updateMetadataEndpoints(&ProviderMetadata{
		TokenURL:  "https://token.example.com/token",
		RevokeURL: "https://token.example.com/revoke",
	})

	if tObj.tokenURL != "https://token.example.com/token" {
		t.Fatalf("split-host token endpoint must be accepted, got %q", tObj.tokenURL)
	}
	if tObj.revocationURL != "https://token.example.com/revoke" {
		t.Fatalf("split-host revocation endpoint must be accepted, got %q", tObj.revocationURL)
	}

	// Same-host too.
	tObj2 := &TraefikOidc{
		logger:      GetSingletonNoOpLogger(),
		providerURL: "https://provider.example.com",
	}
	tObj2.updateMetadataEndpoints(&ProviderMetadata{
		TokenURL:  "https://provider.example.com/token",
		RevokeURL: "https://provider.example.com/revoke",
	})
	if tObj2.tokenURL != "https://provider.example.com/token" || tObj2.revocationURL != "https://provider.example.com/revoke" {
		t.Fatalf("same-host token/revoke must be accepted, got token=%q revoke=%q", tObj2.tokenURL, tObj2.revocationURL)
	}
}

// The streaming and excluded bypasses honor stripAuthorizationHeader too.
func TestServeHTTP_BypassStripsAuthorization(t *testing.T) {
	var captured http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})

	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		excludedURLs:                 map[string]struct{}{"/health": {}},
		stripAuthorizationHeader:     true, // default true
		enableBearerAuth:             false,
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/health", nil)
	req.Header.Set("Authorization", "Bearer raw-client-token")
	rw := httptest.NewRecorder()

	oidc.ServeHTTP(rw, req)

	if captured == nil {
		t.Fatal("expected the bypassed request to reach the backend")
	}
	if got := captured.Get("Authorization"); got != "" {
		t.Fatalf("stripAuthorizationHeader must remove Authorization on the bypass path, got %q", got)
	}
}
