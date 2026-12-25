package traefikoidc

import (
	"crypto/elliptic"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// reencodedSignature returns token with other signature text for the same bytes.
func reencodedSignature(t *testing.T, token string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, token[len(token)-1])
	out := token[:len(token)-1] + string(alphabet[last^1])
	want, _ := base64.RawURLEncoding.DecodeString(token[strings.LastIndexByte(token, '.')+1:])
	got, err := base64.RawURLEncoding.DecodeString(out[strings.LastIndexByte(out, '.')+1:])
	if err != nil || string(got) != string(want) || out == token {
		t.Fatalf("no alternative encoding: %v", err)
	}
	return out
}

// negatedS returns the other valid ECDSA signature, (r, n-s).
func negatedS(t *testing.T, token string) string {
	t.Helper()
	cut := strings.LastIndexByte(token, '.') + 1
	sig, err := base64.RawURLEncoding.DecodeString(token[cut:])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %v", err)
	}
	s := new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(sig[32:]))
	s.FillBytes(sig[32:])
	return token[:cut] + base64.RawURLEncoding.EncodeToString(sig)
}

func TestServeHTTP_RevokedTokenStaysRevokedWithOtherSignatureText(t *testing.T) {
	t.Parallel()
	ts := NewTestSuite(t)
	ts.Setup()
	ecJWK := JWK{
		Kty: "EC", Kid: "ec-kid", Alg: "ES256", Crv: "P-256",
		X: base64.RawURLEncoding.EncodeToString(ts.ecPrivateKey.PublicKey.X.FillBytes(make([]byte, 32))),
		Y: base64.RawURLEncoding.EncodeToString(ts.ecPrivateKey.PublicKey.Y.FillBytes(make([]byte, 32))),
	}
	ts.mockJWKCache.JWKS.Keys = append(ts.mockJWKCache.JWKS.Keys, ecJWK)

	sign := func(alg, sub string) string {
		claims := defaultBearerClaims()
		claims["sub"] = sub
		claims["iat"] = float64(time.Now().Add(-time.Minute).Unix())
		var token string
		var err error
		if alg == "ES256" {
			token, err = createTestJWTWithECKey(ts.ecPrivateKey, alg, "ec-kid", claims)
		} else {
			token, err = createTestJWT(ts.rsaPrivateKey, alg, "test-key-id", claims)
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	cases := []struct {
		name, alg string
		variant   func(*testing.T, string) string
		// oldRecord stores the revocation as earlier releases do.
		oldRecord bool
	}{
		{name: "rsa reencoded", alg: "RS256", variant: reencodedSignature},
		{name: "ecdsa reencoded", alg: "ES256", variant: reencodedSignature},
		{name: "ecdsa negated s", alg: "ES256", variant: negatedS},
		{name: "old record reencoded", alg: "RS256", variant: reencodedSignature, oldRecord: true},
		{name: "old record exact", alg: "RS256", variant: func(_ *testing.T, s string) string { return s }, oldRecord: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			oidc.issuerURL = "https://issuer.example.com"
			oidc.jwkCache = ts.mockJWKCache
			oidc.jwksURL = "https://test-jwks-url.com"
			oidc.tokenBlacklist = NewCache()
			oidc.tokenVerifier = oidc
			oidc.jwtVerifier = oidc
			serve := func(token string) int {
				req := httptest.NewRequest(http.MethodGet, "/api/work", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				rw := httptest.NewRecorder()
				oidc.ServeHTTP(rw, req)
				return rw.Code
			}
			token := sign(tc.alg, "svc-"+strings.ReplaceAll(tc.name, " ", "-"))
			other := sign(tc.alg, "other-"+strings.ReplaceAll(tc.name, " ", "-"))
			variant := tc.variant(t, token)
			if code := serve(token); code != http.StatusOK {
				t.Fatalf("before revocation: status=%d", code)
			}
			if tc.oldRecord {
				oidc.tokenCache.Delete(token)
				oidc.tokenBlacklist.Set(token, true, time.Hour)
			} else {
				oidc.RevokeToken(token)
			}
			if code := serve(token); code != http.StatusUnauthorized {
				t.Fatalf("revoked token: status=%d", code)
			}
			if code := serve(variant); code != http.StatusUnauthorized {
				t.Fatalf("other signature text: status=%d", code)
			}
			if code := serve(other); code != http.StatusOK {
				t.Fatalf("unrelated token: status=%d", code)
			}
		})
	}
}
