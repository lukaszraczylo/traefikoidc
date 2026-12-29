package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// flakyBackend can fail Set and keep the older value.
type flakyBackend struct {
	m       map[string][]byte
	failSet bool
}

func (b *flakyBackend) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	if b.failSet {
		return fmt.Errorf("backend down")
	}
	b.m[k] = v
	return nil
}
func (b *flakyBackend) Get(_ context.Context, k string) ([]byte, time.Duration, bool, error) {
	v, ok := b.m[k]
	return v, 0, ok, nil
}
func (b *flakyBackend) Delete(_ context.Context, k string) (bool, error) {
	if _, ok := b.m[k]; ok {
		delete(b.m, k)
		return true, nil
	}
	return false, nil
}
func (b *flakyBackend) Exists(_ context.Context, k string) (bool, error) {
	_, ok := b.m[k]
	return ok, nil
}
func (b *flakyBackend) Clear(_ context.Context) error {
	b.m = map[string][]byte{}
	return nil
}
func (b *flakyBackend) GetStats() map[string]interface{} { return nil }
func (b *flakyBackend) Close() error                     { return nil }
func (b *flakyBackend) Ping(_ context.Context) error     { return nil }

// After a failed backend Set, Get must serve the fresh local value, not the stale backend one.
func TestR162_CacheSetFailureServesFreshLocalNotStale(t *testing.T) {
	fb := &flakyBackend{m: map[string][]byte{}}
	uc := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Logger:            NewLogger("error"),
		Type:              "token",
		DefaultTTL:        time.Minute,
		CleanupInterval:   time.Minute,
		EnableAutoCleanup: false,
	}, fb)

	uc.Set("k1", "old", time.Minute)
	fb.failSet = true                  // backend stops accepting writes
	uc.Set("k1", "fresh", time.Minute) // local is fresh, backend still "old"

	got, ok := uc.Get("k1")
	if !ok {
		t.Fatal("k1 must still be served after a failed backend write")
	}
	if got != "fresh" {
		t.Fatalf("after a failed backend Set, Get returned stale value %q, want %q", got, "fresh")
	}
}

// A token with kid test-key-id gets no special case: its revoked jti is honored.
func TestR162_TestKeyIdHeaderHonorsRevokedJti(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	oidc := &TraefikOidc{
		tokenCache:     NewTokenCache(),
		tokenBlacklist: &serializingCache{m: map[string]interface{}{}},
	}

	jti := generateRandomString(16)
	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", map[string]interface{}{
		"iss": "https://test-issuer.com",
		"aud": "test-client-id",
		"exp": time.Now().Add(time.Hour).Unix(),
		"sub": "test-subject",
		"jti": jti,
	})
	if err != nil {
		t.Fatalf("createTestJWT: %v", err)
	}

	// Cached claims take the cache path, with no signature check.
	oidc.tokenCache.Set(token, map[string]interface{}{"jti": jti, "sub": "test-subject"}, 5*time.Minute)
	// Revoke the jti.
	oidc.tokenBlacklist.Set(jti, true, 5*time.Minute)

	if err := oidc.verifyTokenWithOpts(token); err == nil {
		t.Fatal("a token whose jti was revoked must be rejected even when its header is test-key-id")
	}
}

// When DCR registers private_key_jwt without ClientAuthMethod set statically, the signer is built
// after registration.
func TestR162_DCRPrivateKeyJwtBuildsSigner(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(ClientRegistrationResponse{
			ClientID:     "dcr-client-id",
			ClientSecret: "dcr-client-secret",
			RedirectURIs: []string{"https://example.com/callback"},
		})
	}))
	defer server.Close()

	logger := NewLogger("error")
	dcrConfig := &DynamicClientRegistrationConfig{
		Enabled: true,
		ClientMetadata: &ClientRegistrationMetadata{
			RedirectURIs:            []string{"https://example.com/callback"},
			TokenEndpointAuthMethod: "private_key_jwt",
		},
	}
	registrar := NewDynamicClientRegistrar(server.Client(), logger, dcrConfig, server.URL)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	tObj := &TraefikOidc{
		dynamicClientRegistrar: registrar,
		dcrConfig:              &DynamicClientRegistrationConfig{RegistrationEndpoint: server.URL},
		logger:                 logger,
		ctx:                    context.Background(),
		dcrClientAssertionBuilder: func() (*ClientAssertionSigner, error) {
			return NewClientAssertionSigner(pemBytes, "RS256", "test-key-id")
		},
	}

	tObj.performDynamicClientRegistration()

	if tObj.clientAuthMethod != "private_key_jwt" {
		t.Fatalf("clientAuthMethod=%q, want private_key_jwt", tObj.clientAuthMethod)
	}
	if tObj.clientAssertion == nil {
		t.Fatal("DCR registered a private_key_jwt client but no client-assertion signer was built")
	}
}
