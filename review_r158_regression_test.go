package traefikoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Discovered token and revocation endpoints on another host than the provider are kept (Google
// splits them).
func TestR158_DiscoveredSplitHostEndpointsPreserved(t *testing.T) {
	tObj := &TraefikOidc{
		logger:      GetSingletonNoOpLogger(),
		providerURL: "https://accounts.google.com",
	}

	meta := &ProviderMetadata{
		Issuer:    "https://accounts.google.com",
		AuthURL:   "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:  "https://oauth2.googleapis.com/token",  // split host
		RevokeURL: "https://oauth2.googleapis.com/revoke", // split host
	}

	tObj.updateMetadataEndpoints(meta)

	if meta.TokenURL == "" {
		t.Error("split-host discovered token endpoint must be preserved; got empty")
	}
	if meta.RevokeURL == "" {
		t.Error("split-host discovered revocation endpoint must be preserved; got empty")
	}
}

// A 200 token response without access_token is an error (RFC 6749 5.1).
func TestR158_ExchangeTokensRejectsBlankAccessToken(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`)) // 200 without tokens
	}))
	defer ts.Close()

	tObj := &TraefikOidc{
		logger:           GetSingletonNoOpLogger(),
		providerURL:      "https://issuer.example.com",
		clientID:         "cid",
		clientSecret:     "secret",
		clientAuthMethod: "client_secret_post",
		tokenURL:         ts.URL,
		tokenHTTPClient:  ts.Client(),
	}

	_, err := tObj.exchangeTokens(context.Background(), "authorization_code", "the-code", "https://issuer.example.com/cb", "")
	if err == nil {
		t.Error("token endpoint returning 200 without access_token must be an error (RFC 6749 §5.1); got success")
	}
	if !strings.Contains(err.Error(), "access_token") {
		t.Errorf("expected access_token-related error, got: %v", err)
	}
}
