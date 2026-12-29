package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A key rotated in place (same kid) must trigger one JWKS refresh and retry, or tokens get 401
// until the 1h JWKS cache expires.
func TestVerifyToken_RefreshOnSignatureFailureAfterRotation(t *testing.T) {
	require := require.New(t)

	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(err)
	keyB, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(err)

	const kid = "rotated-shared-kid"

	// keyA until rotation, then keyB with the same kid.
	var rotated int32
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if atomic.LoadInt32(&rotated) == 1 {
			writeJWKS(t, w, kid, &keyB.PublicKey)
			return
		}
		writeJWKS(t, w, kid, &keyA.PublicKey)
	}))
	defer srv.Close()

	cache := NewJWKCache()

	// Cache the pre-rotation key.
	_, err = cache.GetPublicKey(context.Background(), srv.URL, kid, http.DefaultClient)
	require.NoError(err)

	now := time.Now()
	claims := map[string]any{
		"iss": "https://issuer.example.com",
		"sub": "user-1",
		"aud": "audience1",
		"exp": now.Add(2 * time.Hour).Unix(),
		"iat": now.Add(-time.Minute).Unix(),
	}

	// Rotate and sign with the new key.
	atomic.StoreInt32(&rotated, 1)
	token := signRSAJWTForTest(t, keyB, kid, claims)

	parsed, err := parseJWT(token)
	require.NoError(err)

	oidc := &TraefikOidc{
		jwkCache:               cache,
		jwksURL:                srv.URL,
		issuerURL:              "https://issuer.example.com",
		audience:               "audience1",
		clientID:               "client123",
		httpClient:             http.DefaultClient,
		suppressDiagnosticLogs: true,
	}

	// The refresh-once retry finds keyB.
	require.NoError(oidc.VerifyJWTSignatureAndClaims(parsed, token),
		"token signed with the rotated key (same kid) must verify after a JWKS refresh")
}
