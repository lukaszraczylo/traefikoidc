package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServeHTTP_StrictTLSInstanceDoesNotTrustInsecureFetches(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			_ = json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{{Kty: "RSA", Kid: "k", Alg: "RS256",
				N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/auth",
			"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks",
		})
	}))
	defer idp.Close()

	claims := defaultBearerClaims()
	claims["iss"] = idp.URL
	token, err := createTestJWT(key, "RS256", "k", claims)
	if err != nil {
		t.Fatal(err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}))

	serve := func(name string, change func(*Config)) int {
		config := CreateConfig()
		config.ProviderURL = idp.URL
		config.ClientID = "app"
		config.ClientSecret = "secret"
		config.Audience = "https://api.example.com"
		config.CallbackURL = "/cb"
		config.SessionEncryptionKey = "trust-scope-test-key-that-is-32-bytes-long"
		config.EnableBearerAuth = true
		change(config)
		handler, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), config, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = handler.(*TraefikOidc).Close() })
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "/api/work", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		return rw.Code
	}

	if code := serve("insecure", func(c *Config) { c.InsecureSkipVerify = true }); code != http.StatusOK {
		t.Fatalf("insecure instance: status=%d", code)
	}
	if code := serve("other-trust", func(c *Config) { c.CACertPEM = ca }); code != http.StatusOK {
		t.Fatalf("instance with the CA: status=%d", code)
	}
	if code := serve("strict", func(*Config) {}); code == http.StatusOK {
		t.Fatalf("strict instance accepted what an insecure instance fetched")
	}
}
