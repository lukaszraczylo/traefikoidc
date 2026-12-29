package traefikoidc

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

// signGraphStyleAccessToken builds a JWT in Microsoft Graph's proprietary form: the signature
// covers the SHA256 of the nonce header while the wire token carries the original nonce, so a
// standard verifier rejects it. See
// https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
func signGraphStyleAccessToken(t *testing.T, key *rsa.PrivateKey, kid, originalNonce string, claims map[string]any) string {
	t.Helper()

	wireHeader := map[string]any{
		"alg":   "RS256",
		"kid":   kid,
		"typ":   "JWT",
		"nonce": originalNonce,
	}
	wireHeaderJSON, err := json.Marshal(wireHeader)
	require.NoError(t, err)

	hashed := sha256.Sum256([]byte(originalNonce))
	signedHeader := map[string]any{
		"alg":   "RS256",
		"kid":   kid,
		"typ":   "JWT",
		"nonce": fmt.Sprintf("%x", hashed),
	}
	signedHeaderJSON, err := json.Marshal(signedHeader)
	require.NoError(t, err)

	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)

	wireHeaderB64 := base64.RawURLEncoding.EncodeToString(wireHeaderJSON)
	signedHeaderB64 := base64.RawURLEncoding.EncodeToString(signedHeaderJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signedInput := signedHeaderB64 + "." + claimsB64
	hSign := sha256.Sum256([]byte(signedInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hSign[:])
	require.NoError(t, err)

	return wireHeaderB64 + "." + claimsB64 + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// newAzureFollowupOIDC wires an Azure AD TraefikOidc with a captured error log.
func newAzureFollowupOIDC(t *testing.T, jwks *JWKSet) (*TraefikOidc, *bytes.Buffer) {
	t.Helper()
	tc := newTestCleanup(t)

	errBuf := &bytes.Buffer{}
	logger := &Logger{
		logError: log.New(errBuf, "", 0),
		logInfo:  log.New(io.Discard, "", 0),
		logDebug: log.New(io.Discard, "", 0),
	}

	tokenCache := tc.addTokenCache(NewTokenCache())
	tokenBlacklist := tc.addCache(NewCache())

	oidc := &TraefikOidc{
		issuerURL:         "https://login.microsoftonline.com/tenant-id/v2.0",
		clientID:          "test-client-id",
		audience:          "test-client-id",
		jwksURL:           "https://login.microsoftonline.com/tenant-id/discovery/v2.0/keys",
		limiter:           rate.NewLimiter(rate.Every(time.Second), 100),
		logger:            logger,
		httpClient:        &http.Client{Timeout: 10 * time.Second},
		jwkCache:          &MockJWKCache{JWKS: jwks},
		tokenCache:        tokenCache,
		tokenBlacklist:    tokenBlacklist,
		extractClaimsFunc: extractClaims,
	}
	oidc.tokenVerifier = oidc
	oidc.jwtVerifier = oidc
	require.True(t, oidc.isAzureProvider(), "fixture must be detected as Azure provider")
	return oidc, errBuf
}

// authedSessionWithTokens returns an authenticated session with the given tokens. It carries a
// real ChunkManager, so token getters behave as in production.
func authedSessionWithTokens(t *testing.T, accessToken, idToken string) *SessionData {
	t.Helper()

	chunkLogger := NewLogger("error")
	chunkManager := NewChunkManager(chunkLogger)
	t.Cleanup(chunkManager.Shutdown)

	sd := CreateMockSessionData()
	sd.manager = &SessionManager{
		sessionMaxAge: 24 * time.Hour,
		chunkManager:  chunkManager,
		logger:        chunkLogger,
	}

	sd.mainSession = sessions.NewSession(nil, "main")
	sd.mainSession.Values["authenticated"] = true
	sd.mainSession.Values["created_at"] = time.Now().Unix()

	sd.accessSession = sessions.NewSession(nil, "access")
	sd.accessSession.Values["token"] = accessToken
	sd.accessSession.Values["compressed"] = false

	sd.idTokenSession = sessions.NewSession(nil, "id")
	sd.idTokenSession.Values["token"] = idToken
	sd.idTokenSession.Values["compressed"] = false

	sd.refreshSession = sessions.NewSession(nil, "refresh")
	sd.refreshSession.Values["token"] = ""
	sd.refreshSession.Values["compressed"] = false

	return sd
}

// Sanity check: the crafted token reproduces the rsa verification error from issue #134. It must
// always pass, so the reproducer is not weakened.
func TestIssue134_Followup_GraphAccessTokenReproducesUsersError(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const kid = "azure-followup-kid"
	graphToken := signGraphStyleAccessToken(t, rsaKey, kid, "wire-only-nonce", map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud": "00000003-0000-0000-c000-000000000000",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"sub": "user-azure-id",
		"scp": "User.Read",
	})

	parsedJWT, err := parseJWT(graphToken)
	require.NoError(t, err)
	pubKey := &rsaKey.PublicKey
	alg, _ := parsedJWT.Header["alg"].(string)
	verifyErr := verifySignatureWithKey(graphToken, pubKey, alg)
	require.Error(t, verifyErr)
	assert.Contains(t, verifyErr.Error(), "crypto/rsa: verification error",
		"reproducer must emit the exact error string reported on issue #134")
}

// An Azure access token with the proprietary nonce header (Graph) must be treated as opaque: skip
// JWT verification, fall back to the ID token, log no errors.
func TestIssue134_Followup_ValidateAzureTokensSkipsGraphAccessToken(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const kid = "azure-followup-kid"
	jwk := JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	jwks := &JWKSet{Keys: []JWK{jwk}}

	now := time.Now()
	exp := now.Add(time.Hour).Unix()

	graphAccessToken := signGraphStyleAccessToken(t, rsaKey, kid, "wire-only-nonce-azure-graph", map[string]any{
		"iss":   "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud":   "00000003-0000-0000-c000-000000000000",
		"exp":   exp,
		"iat":   now.Unix(),
		"sub":   "user-azure-id",
		"appid": "test-client-id",
		"scp":   "User.Read",
	})

	idToken, err := createTestJWT(rsaKey, "RS256", kid, map[string]any{
		"iss":   "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud":   "test-client-id",
		"exp":   exp,
		"iat":   now.Add(-2 * time.Minute).Unix(),
		"nbf":   now.Add(-2 * time.Minute).Unix(),
		"sub":   "user-azure-id",
		"email": "user@example.com",
		"nonce": "id-token-oidc-nonce",
		"jti":   "id-token-jti-followup",
	})
	require.NoError(t, err)

	oidc, errBuf := newAzureFollowupOIDC(t, jwks)
	session := authedSessionWithTokens(t, graphAccessToken, idToken)

	rs := (&requestState{}).captureSession(session)
	authenticated, needsRefresh, expired := oidc.validateAzureTokensRS(rs)

	output := errBuf.String()
	assert.NotContains(t, output, "crypto/rsa: verification error",
		"validateAzureTokens must not log rsa verification error for Graph-style access tokens; got: %q", output)
	assert.NotContains(t, output, "DIAGNOSTIC: Signature verification failed",
		"DIAGNOSTIC line must not fire for Graph-style access tokens; got: %q", output)
	assert.NotContains(t, output, "UNKNOWN token verification failed",
		"UNKNOWN classification log must not fire for Graph-style access tokens; got: %q", output)

	assert.True(t, authenticated, "session must remain authenticated via the ID token fallback")
	assert.False(t, needsRefresh, "valid ID token must not signal a refresh need")
	assert.False(t, expired, "valid ID token must not be reported as expired")
}

// Classifier for the nonce JWT header.
func TestIssue134_Followup_IsUnverifiableAzureAccessToken_Detection(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const kid = "azure-detection-kid"
	standardToken, err := createTestJWT(rsaKey, "RS256", kid, map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud": "test-client-id",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"sub": "user-azure-id",
	})
	require.NoError(t, err)

	graphToken := signGraphStyleAccessToken(t, rsaKey, kid, "wire-only-nonce", map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud": "00000003-0000-0000-c000-000000000000",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"sub": "user-azure-id",
		"scp": "User.Read",
	})

	oidc, _ := newAzureFollowupOIDC(t, &JWKSet{})

	cases := []struct {
		name           string
		token          string
		wantUnverified bool
	}{
		{name: "standard JWT without nonce header", token: standardToken, wantUnverified: false},
		{name: "Microsoft proprietary token (nonce in header)", token: graphToken, wantUnverified: true},
		{name: "garbage token treated as unverifiable", token: "not-a-jwt-at-all", wantUnverified: true},
		{name: "empty token treated as unverifiable", token: "", wantUnverified: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := oidc.isUnverifiableAzureAccessToken(tc.token)
			assert.Equal(t, tc.wantUnverified, got)
		})
	}
}

// A normally signed access token for our own API (no nonce header) is still verified.
func TestIssue134_Followup_StandardAzureAccessTokenStillVerifies(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const kid = "azure-standard-kid"
	jwk := JWK{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid,
		N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	jwks := &JWKSet{Keys: []JWK{jwk}}

	now := time.Now()
	exp := now.Add(time.Hour).Unix()

	// aud is the app, no nonce header.
	accessToken, err := createTestJWT(rsaKey, "RS256", kid, map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud": "test-client-id",
		"exp": exp,
		"iat": now.Add(-2 * time.Minute).Unix(),
		"nbf": now.Add(-2 * time.Minute).Unix(),
		"sub": "user-azure-id",
		"scp": "api.read",
		"jti": "standard-access-jti",
	})
	require.NoError(t, err)

	idToken, err := createTestJWT(rsaKey, "RS256", kid, map[string]any{
		"iss":   "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud":   "test-client-id",
		"exp":   exp,
		"iat":   now.Add(-2 * time.Minute).Unix(),
		"nbf":   now.Add(-2 * time.Minute).Unix(),
		"sub":   "user-azure-id",
		"email": "user@example.com",
		"nonce": "id-token-oidc-nonce",
		"jti":   "standard-id-jti",
	})
	require.NoError(t, err)

	oidc, errBuf := newAzureFollowupOIDC(t, jwks)
	session := authedSessionWithTokens(t, accessToken, idToken)

	rs := (&requestState{}).captureSession(session)
	authenticated, needsRefresh, expired := oidc.validateAzureTokensRS(rs)

	assert.True(t, authenticated, "standard Azure access token must verify and authenticate")
	assert.False(t, needsRefresh)
	assert.False(t, expired)
	assert.NotContains(t, errBuf.String(), "crypto/rsa: verification error",
		"standard Azure token must not produce signature errors")
}

// A Graph access token with no ID token stays authenticated (opaque).
func TestIssue134_Followup_GraphAccessTokenWithoutIDToken(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const kid = "azure-no-idt-kid"
	jwk := JWK{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid,
		N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	jwks := &JWKSet{Keys: []JWK{jwk}}

	graphAccessToken := signGraphStyleAccessToken(t, rsaKey, kid, "wire-only-nonce-no-idt", map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud": "00000003-0000-0000-c000-000000000000",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"sub": "user-azure-id",
		"scp": "User.Read",
	})

	oidc, errBuf := newAzureFollowupOIDC(t, jwks)
	session := authedSessionWithTokens(t, graphAccessToken, "")

	rs := (&requestState{}).captureSession(session)
	authenticated, needsRefresh, expired := oidc.validateAzureTokensRS(rs)

	assert.True(t, authenticated, "Graph token without ID token must remain authenticated (matches existing opaque-token semantics)")
	assert.False(t, needsRefresh)
	assert.False(t, expired)
	assert.NotContains(t, errBuf.String(), "crypto/rsa: verification error")
}

// A forged JWT with a nonce header and aud = our clientID must not authenticate: an opaque access
// token authorizes nothing without a verifiable ID token.
func TestIssue134_Followup_ConfusedDeputyAttackDoesNotBypassVerification(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	attackerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	const kid = "azure-attack-kid"
	jwk := JWK{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid,
		N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
	jwks := &JWKSet{Keys: []JWK{jwk}}

	// Forged with the attacker's key, with a nonce header.
	forgedAccessToken := signGraphStyleAccessToken(t, attackerKey, kid, "attacker-nonce", map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud": "test-client-id",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"sub": "attacker",
		"scp": "admin",
	})

	// Forged ID token must fail against the tenant JWKS.
	forgedIDToken, err := createTestJWT(attackerKey, "RS256", kid, map[string]any{
		"iss":   "https://login.microsoftonline.com/tenant-id/v2.0",
		"aud":   "test-client-id",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Add(-2 * time.Minute).Unix(),
		"nbf":   time.Now().Add(-2 * time.Minute).Unix(),
		"sub":   "attacker",
		"email": "attacker@evil.example",
		"nonce": "id-token-oidc-nonce",
		"jti":   "attacker-id-jti",
	})
	require.NoError(t, err)

	oidc, _ := newAzureFollowupOIDC(t, jwks)
	session := authedSessionWithTokens(t, forgedAccessToken, forgedIDToken)

	rs := (&requestState{}).captureSession(session)
	authenticated, _, _ := oidc.validateAzureTokensRS(rs)
	assert.False(t, authenticated,
		"attacker's forged tokens must not authenticate even when the access token has a nonce header — ID token verification rejects the wrong-key signature")
}
