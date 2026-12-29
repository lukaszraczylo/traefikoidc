package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func dcrTestRegistrar() *DynamicClientRegistrar {
	return NewDynamicClientRegistrar(&http.Client{}, GetSingletonNoOpLogger(), &DynamicClientRegistrationConfig{
		ClientMetadata: &ClientRegistrationMetadata{
			TokenEndpointAuthMethod: "client_secret_post",
			RedirectURIs:            []string{"https://app.example.com/callback"},
		},
	}, "https://provider.example.com")
}

// A stored DCR record with an empty client_secret is rejected for secret-based auth methods.
func TestDynamicRegistrar_LoadPathRejectsEmptySecret(t *testing.T) {
	r := dcrTestRegistrar()

	if r.areCredentialsValid(&ClientRegistrationResponse{ClientID: "c", ClientSecret: ""}) {
		t.Fatal("a secret-based stored record with an empty client_secret must be rejected")
	}
	if !r.areCredentialsValid(&ClientRegistrationResponse{ClientID: "c", ClientSecret: "s"}) {
		t.Fatal("a secret-based stored record with a client_secret must be accepted")
	}
}

// Without operator registration scopes the request advertises the runtime scopes, since some IdPs
// grant only registered ones (Keycloak offline_access, Auth0).
func TestDynamicRegistrar_BuildRegRequestSeedsRuntimeScopes(t *testing.T) {
	r := dcrTestRegistrar()
	r.scopes = []string{"openid", "profile", "offline_access"}

	body, err := r.buildRegistrationRequest()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var reqData map[string]interface{}
	if err := json.Unmarshal(body, &reqData); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if scope, ok := reqData["scope"].(string); !ok || scope != "openid profile offline_access" {
		t.Fatalf("registration must advertise runtime scopes when no operator scope set, got %q", reqData["scope"])
	}
}

// A refresh whose discovery issuer is empty or host-mismatched keeps the previous issuer.
func TestUpdateMetadataEndpoints_PreservesIssuerOnEmpty(t *testing.T) {
	tObj := &TraefikOidc{
		logger:      GetSingletonNoOpLogger(),
		providerURL: "https://provider.example.com",
		issuerURL:   "https://issuer.example.com",
	}

	tObj.updateMetadataEndpoints(&ProviderMetadata{Issuer: ""})

	if tObj.issuerURL != "https://issuer.example.com" {
		t.Fatalf("issuer must be preserved when discovery is empty, got %q", tObj.issuerURL)
	}
	// The snapshot agrees.
	snap := tObj.metadataSnapshot.Load()
	if snap != nil {
		if ss, ok := snap.(*MetadataSnapshot); ok && ss.IssuerURL != "https://issuer.example.com" {
			t.Fatalf("snapshot issuer must also be preserved, got %q", ss.IssuerURL)
		}
	}
}

// validateTokenExpiryRS applies the same ClockSkewToleranceFuture leeway as jwt.Verify.
func TestValidateTokenExpiryRS_AppliesClockSkewLeeway(t *testing.T) {
	tObj := &TraefikOidc{
		logger: GetSingletonNoOpLogger(),
	}
	tObj.tokenCache = NewTokenCache()
	// Expired 60s ago, inside the 2-minute leeway.
	claims := map[string]interface{}{"exp": float64(time.Now().Add(-60 * time.Second).Unix())}
	tObj.tokenCache.Set("tok", claims, time.Hour)

	valid, _, _ := tObj.validateTokenExpiryRS(&requestState{}, "tok")
	if !valid {
		t.Fatal("token 60s past exp must still be valid within the clock-skew leeway window")
	}
}

// With allowUnauthenticatedPreflight, a CORS preflight (Origin and Access-Control-Request-Method, no
// cookie) passes, or the browser blocks cross-origin calls.
func TestShouldBypassAuth_PassesOptions(t *testing.T) {
	tObj := &TraefikOidc{
		logger: GetSingletonNoOpLogger(),
		// OPTIONS needs auth by default; this exercises the opt-in.
		allowUnauthenticatedPreflight: true,
	}
	req := httptest.NewRequest(http.MethodOptions, "/api/resource", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	bypass, reason := tObj.shouldBypassAuth(req)
	if !bypass {
		t.Fatal("OPTIONS preflight must bypass auth")
	}
	if reason != bypassReasonOptions {
		t.Fatalf("OPTIONS bypass reason = %q, want %q", reason, bypassReasonOptions)
	}
}

// A kid miss on a cooldown-cached keyset triggers one ungated live refresh, for a provider lagging
// its own rotation.
func TestGetPublicKey_RefreshesPastCooldownOnKidMiss(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	const kid = "rotating-kid"
	kidJWK := JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	otherJWK := JWK{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: "some-other-key",
		N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}

	var fetchCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&fetchCount, 1)
		if n == 1 {
			// First fetch lacks the kid.
			_ = json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{otherJWK}})
			return
		}
		// Second fetch has it.
		_ = json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{kidJWK}})
	}))
	defer server.Close()

	backend, err := NewMemoryBackendForTest(t)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	defer backend.Close()

	cache := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type:   CacheTypeJWK,
		Logger: GetSingletonNoOpLogger(),
	}, backend)
	defer cache.Close()

	jwkCache := &JWKCache{cache: cache}
	ctx := context.Background()

	// Call 1: fresh refresh without the kid.
	if _, err := jwkCache.GetPublicKey(ctx, server.URL, kid, http.DefaultClient); err == nil {
		t.Fatalf("call 1 must fail: provider had not yet published the kid")
	}
	// Call 2 gets the cached set, then one ungated refresh finds the key.
	pub, err := jwkCache.GetPublicKey(ctx, server.URL, kid, http.DefaultClient)
	if err != nil {
		t.Fatalf("call 2 must recover the key on the ungated refresh, got: %v", err)
	}
	if pub == nil {
		t.Fatal("GetPublicKey returned nil key")
	}
	if got := atomic.LoadInt32(&fetchCount); got != 2 {
		t.Fatalf("expected exactly 2 live fetches (1 fresh + 1 ungated pick-up), got %d", got)
	}
}
