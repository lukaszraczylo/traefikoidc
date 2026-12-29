// Package traefikoidc provides OIDC authentication middleware for Traefik.
// This file holds token verification, caching, refresh and revocation.
package traefikoidc

import (
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

// ErrRateLimitExceeded means the shared token-origin rate limiter is exhausted.
// handleCallback answers it with 429, not 500.
var ErrRateLimitExceeded = errors.New("request rate limit exceeded")

// VerifyToken verifies an ID or access token (format, blacklist, signature via
// JWKS, claims) and caches the successful result.
//
//nolint:gocognit,gocyclo // Complex token verification logic requires multiple security checks
func (t *TraefikOidc) VerifyToken(token string) error {
	return t.verifyTokenWithOpts(token)
}

// clientCredentials returns a consistent snapshot under metadataMu. DCR rewrites
// these fields at runtime, so request paths must not read them directly.
func (t *TraefikOidc) clientCredentials() (clientID, clientSecret, clientAuthMethod, audience string, clientAssertion *ClientAssertionSigner) {
	t.metadataMu.RLock()
	defer t.metadataMu.RUnlock()
	return t.clientID, t.clientSecret, t.clientAuthMethod, t.audience, t.clientAssertion
}

// verifyTokenWithOpts is the verification pipeline of the cookie and bearer paths.
//
//nolint:gocognit,gocyclo // Complex token verification logic requires multiple security checks
func (t *TraefikOidc) verifyTokenWithOpts(token string) error {
	if token == "" {
		return fmt.Errorf("invalid JWT format: token is empty")
	}

	if strings.Count(token, ".") != 2 {
		return fmt.Errorf("invalid JWT format: expected JWT with 3 parts, got %d parts", strings.Count(token, ".")+1)
	}

	if len(token) < 10 {
		return fmt.Errorf("token too short to be valid JWT")
	}

	if t.isTokenBlacklisted(token) {
		return fmt.Errorf("token is blacklisted (raw string) in cache")
	}

	// Fast path: a cached token passed all checks, so skip the parse. Dashboards
	// revalidate the same token many times per second.
	if t.tokenCache != nil {
		if claims, exists := t.tokenCache.Get(token); exists && len(claims) > 0 {
			// A cached hit must still honor a JTI blacklist: the IdP may reuse a revoked
			// token's jti under another raw value.
			if !t.disableReplayDetection {
				if jti, ok := claims["jti"].(string); ok && jti != "" {
					if t.isJTIBlacklisted(jti) {
						return fmt.Errorf("token replay detected (jti: %s) in cache", jti)
					}
				}
			}
			return nil
		}
	}

	parsedJWT, parseErr := parseJWT(token)
	if parseErr != nil {
		return fmt.Errorf("failed to parse JWT for blacklist check: %w", parseErr)
	}

	tokenType := "UNKNOWN"
	clientID := ""
	clientID, _, _, _, _ = t.clientCredentials()
	if aud, ok := parsedJWT.Claims["aud"]; ok {
		if audStr, ok := aud.(string); ok && audStr == clientID {
			tokenType = "ID_TOKEN"
		}
	}
	if scope, ok := parsedJWT.Claims["scope"]; ok {
		if _, ok := scope.(string); ok {
			tokenType = "ACCESS_TOKEN"
		}
	}

	// First-time JTI replay check; a cache hit is checked above.
	if jti, ok := parsedJWT.Claims["jti"].(string); ok && jti != "" {
		if !t.disableReplayDetection {
			if t.isJTIBlacklisted(jti) {
				return fmt.Errorf("token replay detected (jti: %s) in cache", jti)
			}
		}
	}

	jwt := parsedJWT

	if err := t.VerifyJWTSignatureAndClaims(jwt, token); err != nil {
		if !strings.Contains(err.Error(), "token has expired") {
			t.safeLogErrorf("%s token verification failed: %v", tokenType, err)
		}
		return err
	}

	// Charged after verification: the limiter is shared, so a failing token must not
	// spend it.
	if !t.limiter.Allow() {
		return fmt.Errorf("%w", ErrRateLimitExceeded)
	}

	t.cacheVerifiedToken(token, jwt.Claims)

	// JTI revocation is enforced by the blacklist check above. Only backchannel
	// logout (logout.go) records jtis for replay detection.

	return nil
}

// verifyToken delegates to t.tokenVerifier.
func (t *TraefikOidc) verifyToken(token string) error {
	return t.tokenVerifier.VerifyToken(token)
}

// cacheVerifiedToken caches the claims of a verified token until it expires.
func (t *TraefikOidc) cacheVerifiedToken(token string, claims map[string]interface{}) {
	// A concurrent RevokeToken may have blacklisted the token since the check above:
	// do not cache it.
	if t.isTokenBlacklisted(token) {
		return
	}
	if jti, okv := claims["jti"].(string); okv && jti != "" && t.isJTIBlacklisted(jti) {
		return
	}

	expClaim, ok := claims["exp"].(float64)
	if !ok {
		t.safeLogError("Failed to cache token: invalid 'exp' claim type")
		return
	}

	expirationTime := time.Unix(int64(expClaim), 0)
	now := time.Now()
	duration := expirationTime.Sub(now)
	// ClockSkewToleranceFuture lets an expired token verify; do not cache it with a
	// negative TTL.
	if duration > 0 {
		t.tokenCache.Set(token, claims, duration)
	}
}

// detectTokenType reports whether the token is an ID token (false: access token).
// The verdict is cached.
//
//nolint:gocognit,gocyclo // Complex token type detection with multiple provider-specific checks
func (t *TraefikOidc) detectTokenType(jwt *JWT, token string) bool {
	// Hash the full token: JWT prefixes are the header, identical per alg+kid, so
	// tokens would collide.
	sum := sha256.Sum256([]byte(token))
	cacheKey := t.verdictKey(hex.EncodeToString(sum[:]))

	clientID, _, _, _, _ := t.clientCredentials()

	// Check cache first
	if t.tokenTypeCache != nil {
		if cachedType, found := t.tokenTypeCache.Get(cacheKey); found {
			if isIDToken, ok := cachedType.(bool); ok {
				return isIDToken
			}
		}
	}

	// Perform optimized detection
	isIDToken := false

	// 1. Check 'nonce' claim first (most definitive for ID tokens - short circuit)
	if nonce, ok := jwt.Claims["nonce"]; ok {
		if _, ok := nonce.(string); ok {
			if !t.suppressDiagnosticLogs {
				t.safeLogDebugf("ID token detected via nonce claim")
			}
			// Cache and return immediately
			if t.tokenTypeCache != nil {
				t.tokenTypeCache.Set(cacheKey, true, 5*time.Minute)
			}
			return true
		}
	}

	// 2. Check 'typ' header for "at+jwt" (definitive for access tokens - short circuit)
	if typ, ok := jwt.Header["typ"].(string); ok && typ == "at+jwt" {
		// RFC 9068 compliant access token
		if !t.suppressDiagnosticLogs {
			t.safeLogDebugf("RFC 9068 access token detected (typ=at+jwt)")
		}
		// Cache and return immediately
		if t.tokenTypeCache != nil {
			t.tokenTypeCache.Set(cacheKey, false, 5*time.Minute)
		}
		return false
	}

	// 3. Check 'token_use' claim (definitive if present - short circuit)
	if tokenUse, ok := jwt.Claims["token_use"].(string); ok {
		switch tokenUse {
		case "id":
			if !t.suppressDiagnosticLogs {
				t.safeLogDebugf("ID token detected via token_use claim")
			}
			// Cache and return
			if t.tokenTypeCache != nil {
				t.tokenTypeCache.Set(cacheKey, true, 5*time.Minute)
			}
			return true
		case "access":
			if !t.suppressDiagnosticLogs {
				t.safeLogDebugf("Access token detected via token_use claim")
			}
			// Cache and return
			if t.tokenTypeCache != nil {
				t.tokenTypeCache.Set(cacheKey, false, 5*time.Minute)
			}
			return false
		}
	}

	// 4. Check 'scope' claim (strong indicator for access tokens)
	if scope, ok := jwt.Claims["scope"]; ok {
		if _, ok := scope.(string); ok {
			if !t.suppressDiagnosticLogs {
				t.safeLogDebugf("Access token detected via scope claim")
			}
			// Cache and return
			if t.tokenTypeCache != nil {
				t.tokenTypeCache.Set(cacheKey, false, 5*time.Minute)
			}
			return false
		}
	}

	// 5. Check if aud == clientID only (ID token pattern)
	if aud, ok := jwt.Claims["aud"]; ok {
		// Check string audience
		if audStr, ok := aud.(string); ok && audStr == clientID {
			isIDToken = true
		} else if audArr, ok := aud.([]interface{}); ok {
			// Any aud entry equal to clientID counts: ID tokens may carry several entries,
			// and treating them as access tokens rejected valid logins.
			for _, v := range audArr {
				if str, ok := v.(string); ok && str == clientID {
					isIDToken = true
					break
				}
			}
		}
	}

	// Cache the result
	if t.tokenTypeCache != nil {
		t.tokenTypeCache.Set(cacheKey, isIDToken, 5*time.Minute)
	}

	// Log detection result in debug mode
	if !t.suppressDiagnosticLogs {
		if isIDToken {
			t.safeLogDebugf("ID token detected via audience matching")
		} else {
			t.safeLogDebugf("Defaulting to access token")
		}
	}

	return isIDToken
}

// VerifyJWTSignatureAndClaims checks the JWT signature against the provider
// JWKS and validates issuer, audience and expiry.
func (t *TraefikOidc) VerifyJWTSignatureAndClaims(jwt *JWT, token string) error {
	t.safeLogDebugf("Verifying JWT signature and claims")

	t.metadataMu.RLock()
	jwksURL := t.jwksURL
	t.metadataMu.RUnlock()

	kid, ok := jwt.Header["kid"].(string)
	if !ok {
		return fmt.Errorf("missing key ID in token header")
	}
	alg, ok := jwt.Header["alg"].(string)
	if !ok {
		return fmt.Errorf("missing algorithm in token header")
	}

	if !t.suppressDiagnosticLogs {
		t.safeLogDebugf("DIAGNOSTIC: Looking for kid=%s, alg=%s in JWKS", kid, alg)
	}

	pubKey, err := t.jwkCache.GetPublicKey(context.Background(), jwksURL, kid, t.httpClient)
	if err != nil {
		return fmt.Errorf("failed to get public key: %w", err)
	}

	if err := verifySignatureWithKey(token, pubKey, alg); err != nil {
		// The provider may rotate keys in place under the same kid: refetch JWKS once and
		// retry.
		if freshKey, ferr := t.jwkCache.getPublicKeyFresh(context.Background(), jwksURL, kid, t.httpClient); ferr == nil {
			if verr := verifySignatureWithKey(token, freshKey, alg); verr == nil {
				err = nil
			}
		}
		if err != nil {
			if !t.suppressDiagnosticLogs {
				// Microsoft Graph access tokens carry a proprietary nonce header and cannot be
				// verified by clients; log those at debug.
				if _, isMSProprietary := jwt.Header["nonce"]; isMSProprietary {
					t.safeLogDebugf("DIAGNOSTIC: Signature verification failed for kid=%s, alg=%s (Microsoft proprietary nonce header — token is opaque to clients): %v", kid, alg, err)
				} else {
					t.safeLogErrorf("DIAGNOSTIC: Signature verification failed for kid=%s, alg=%s: %v", kid, alg, err)
				}
			}
			return fmt.Errorf("signature verification failed: %w", err)
		}
	}

	if !t.suppressDiagnosticLogs {
		t.safeLogDebugf("DIAGNOSTIC: Signature verification successful for kid=%s", kid)
	}

	// Detect token type (cached for performance)
	isIDToken := t.detectTokenType(jwt, token)

	// Expected audience. clientCredentials snapshots it because DCR rewrites it.
	clientID, _, _, audience, _ := t.clientCredentials()
	expectedAudience := audience // Default to configured audience
	if isIDToken {
		if t.strictAudienceValidation && audience != "" && audience != clientID {
			// Strict mode: detectTokenType calls a token with clientID in aud an ID token,
			// which would skip the configured audience; enforce it anyway.
			expectedAudience = audience
		} else {
			expectedAudience = clientID
		}
	}
	if !t.suppressDiagnosticLogs {
		if isIDToken {
			t.safeLogDebugf("ID token detected, validating with client_id: %s", expectedAudience)
		} else {
			t.safeLogDebugf("Access token detected, validating with audience: %s", expectedAudience)
		}
	}

	t.metadataMu.RLock()
	issuerURL := t.issuerURL
	t.metadataMu.RUnlock()

	// JWT.Verify does no replay detection; verifyTokenWithOpts checks the blacklist.
	if err := jwt.Verify(issuerURL, expectedAudience); err != nil {
		return fmt.Errorf("standard claim verification failed: %w", err)
	}

	return nil
}

// refreshToken refreshes the session tokens under the session's refreshMutex. It
// returns false when the refresh fails, the session is stale or the save fails.
//
//nolint:gocognit // Complex token refresh logic with multiple error handling paths
func (t *TraefikOidc) refreshToken(rw http.ResponseWriter, req *http.Request, session *SessionData) bool {
	session.refreshMutex.Lock()
	defer session.refreshMutex.Unlock()

	t.logger.Debug("Attempting to refresh token (mutex acquired)")

	if !session.inUse.Load() {
		t.logger.Debug("refreshToken aborted: Session no longer in use")
		return false
	}

	initialRefreshToken := session.GetRefreshToken()
	if initialRefreshToken == "" {
		t.logger.Debug("No refresh token found in session")
		return false
	}

	// A logout must not be undone by a provider that still honors the token. The IdP
	// check must run first: the refresh replaces the sid and sub source.
	if t.isTokenBlacklisted(initialRefreshToken) || t.sessionRejected(session) || t.loggedOutByIdP(session) {
		t.logger.Info("Refusing to refresh a logged-out or foreign session")
		t.discardSession(rw, req, session)
		return false
	}

	if t.isGoogleProvider() {
		t.logger.Debug("Google OIDC provider detected for token refresh operation")
	} else if t.isAzureProvider() {
		t.logger.Debug("Azure AD provider detected for token refresh operation")
	}

	tokenPrefix := initialRefreshToken
	if len(initialRefreshToken) > 10 {
		tokenPrefix = initialRefreshToken[:10]
	}
	t.logger.Debugf("Attempting refresh with token starting with %s...", tokenPrefix)

	newToken, err := t.coordinatedTokenRefresh(req, initialRefreshToken)
	if err != nil {
		errMsg := err.Error()
		if strings.Contains(errMsg, "invalid_grant") || strings.Contains(errMsg, "token expired") {
			t.logger.Debug("Refresh token expired or revoked: %v", err)
			t.discardSession(rw, req, session)
		} else if strings.Contains(errMsg, "invalid_client") {
			t.logger.Errorf("Client credentials rejected: %v - check client_id and client_secret configuration", err)
		} else if t.isGoogleProvider() && strings.Contains(errMsg, "invalid_request") {
			t.logger.Errorf("Google OIDC provider error: %v - check scope configuration includes 'offline_access' and prompt=consent is used during authentication", err)
		} else {
			t.logger.Errorf("Token refresh failed: %v", err)
		}

		return false
	}

	if newToken.IDToken == "" {
		t.logger.Info("Provider did not return a new ID token during refresh")
		if !t.persistRotatedRefreshToken(req, rw, session, newToken, "missing ID token") {
			return false
		}
		return false
	}

	if err = t.verifyToken(newToken.IDToken); err != nil {
		t.logger.Debug("Failed to verify newly obtained ID token: %v", err)
		if !t.persistRotatedRefreshToken(req, rw, session, newToken, "failed ID token verification") {
			return false
		}
		return false
	}

	currentRefreshToken := session.GetRefreshToken()
	if initialRefreshToken != currentRefreshToken {
		t.logger.Infof("refreshToken aborted: Session refresh token changed concurrently during refresh attempt.")
		return false
	}

	t.logger.Debugf("Concurrency check passed. Updating session with new tokens.")

	claims, err := t.extractClaimsFunc(newToken.IDToken)
	if err != nil {
		t.logger.Errorf("refreshToken failed: Failed to extract claims from refreshed token: %v", err)
		if !t.persistRotatedRefreshToken(req, rw, session, newToken, "failed to extract claims from refreshed token") {
			return false
		}
		return false
	}
	userIdentifier, _ := claimScalarString(claims[t.userIdentifierClaim])
	if userIdentifier == "" {
		if t.userIdentifierClaim != "sub" {
			userIdentifier, _ = claimScalarString(claims["sub"])
		}
		if userIdentifier == "" {
			t.logger.Errorf("refreshToken failed: User identifier claim '%s' missing or empty in refreshed token", t.userIdentifierClaim)
			if !t.persistRotatedRefreshToken(req, rw, session, newToken, "missing user identifier") {
				return false
			}
			return false
		}
		t.logger.Debugf("Configured claim '%s' not found in refreshed token, using 'sub' claim as fallback", t.userIdentifierClaim)
	}
	// A refreshed ID token with another identifier must not replace the identity
	// that passed authorization at login.
	if prev := session.GetUserIdentifier(); prev != "" && prev != userIdentifier {
		t.logger.Infof("refreshToken aborted: refreshed token held a different user identifier (%q) than the active session (%q)", userIdentifier, prev)
		if !t.persistRotatedRefreshToken(req, rw, session, newToken, "user identifier mismatch") {
			return false
		}
		return false
	}
	session.SetUserIdentifier(userIdentifier)

	// Get token expiry information for logging
	var expiryTime time.Time
	if expClaim, ok := claims["exp"].(float64); ok {
		expiryTime = time.Unix(int64(expClaim), 0)
		t.logger.Debugf("New token expires at: %v (in %v)", expiryTime, time.Until(expiryTime))
	}

	// An empty stored access token next to a refresh token means "needs refresh", so
	// storing one loops forever. Keep the previous tokens.
	if newToken.AccessToken == "" {
		t.logger.Infof("Provider returned an empty access token during refresh; keeping previous tokens")
		if !t.persistRotatedRefreshToken(req, rw, session, newToken, "empty access token") {
			return false
		}
		return false
	}

	session.SetIDToken(newToken.IDToken)
	session.SetAccessToken(newToken.AccessToken)
	session.SetAccessTokenExpiresAt(newToken.AccessToken, accessTokenExpiry(newToken, time.Now()))

	if newToken.RefreshToken != "" {
		t.logger.Debug("Received new refresh token from provider")
		session.SetRefreshToken(newToken.RefreshToken)
	} else {
		t.logger.Debug("Provider did not return a new refresh token, keeping the existing one")
		session.SetRefreshToken(initialRefreshToken)
	}

	if err := session.SetAuthenticated(true); err != nil {
		t.logger.Errorf("refreshToken failed: Failed to set authenticated flag: %v", err)
		// Clear tokens on failure to maintain consistent state
		session.SetAccessToken("")
		session.SetIDToken("")
		session.SetRefreshToken("")
		session.SetUserIdentifier("")
		return false
	}

	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("refreshToken failed: Failed to save session after successful token refresh: %v", err)
		// Could not persist: also clear the rotated tokens, since the old refresh token
		// is consumed and the session would be half rotated.
		if err := session.SetAuthenticated(false); err != nil {
			t.logger.Errorf("Failed to set authenticated to false: %v", err)
		}
		session.SetRefreshToken("")
		session.SetAccessToken("")
		session.SetIDToken("")
		session.SetUserIdentifier("")
		return false
	}

	t.logger.Debugf("Token refresh successful and session saved")
	return true
}

// discardSession removes every token and the authentication state.
func (t *TraefikOidc) discardSession(rw http.ResponseWriter, req *http.Request, session *SessionData) {
	if err := session.SetAuthenticated(false); err != nil {
		t.logger.Errorf("Failed to set authenticated to false: %v", err)
	}
	session.SetRefreshToken("")
	session.SetAccessToken("")
	session.SetIDToken("")
	session.SetUserIdentifier("")
	// Clear CSRF state too, against replay.
	session.SetCSRF("")
	session.SetNonce("")
	session.SetCodeVerifier("")
	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("Failed to clear session: %v", err)
	}
}

// coordinatedTokenRefresh runs the refresh grant through the RefreshCoordinator:
// concurrent requests with one refresh token share one call, which avoids
// invalid_grant under rotation. Without a coordinator (test literals) it calls
// directly.
func (t *TraefikOidc) coordinatedTokenRefresh(req *http.Request, refreshToken string) (*TokenResponse, error) {
	if t.refreshCoordinator == nil {
		return t.tokenExchanger.GetNewTokenWithRefreshToken(refreshToken)
	}

	parentCtx := context.Background()
	if req != nil {
		parentCtx = req.Context()
	}
	ctx, cancel := context.WithTimeout(parentCtx, refreshCoordinatorWaitTimeout)
	defer cancel()

	sessionID := refreshCoordinatorSessionID(refreshToken)

	return t.refreshCoordinator.CoordinateRefresh(
		ctx,
		sessionID,
		refreshToken,
		func() (*TokenResponse, error) {
			// Cross-replica dedup: after failover or rerouting, two replicas would post the
			// same refresh token.
			if cached, ok := t.lookupCachedRefreshResult(sessionID); ok {
				return cached, nil
			}
			resp, err := t.tokenExchanger.GetNewTokenWithRefreshToken(refreshToken)
			if err == nil && resp != nil {
				t.cacheRefreshResult(sessionID, resp)
			}
			return resp, err
		},
	)
}

// persistRotatedRefreshToken saves a refresh token the IdP rotated during an
// exchange whose response was then rejected. Rotation consumes the old token, so
// dropping the new one forces a logout.
func (t *TraefikOidc) persistRotatedRefreshToken(req *http.Request, rw http.ResponseWriter, session *SessionData, newToken *TokenResponse, reason string) bool {
	if newToken == nil || newToken.RefreshToken == "" {
		return true // nothing rotated; nothing to persist
	}
	session.SetRefreshToken(newToken.RefreshToken)
	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("refreshToken failed to persist rotated refresh token after %s: %v", reason, err)
		session.SetRefreshToken(newToken.RefreshToken) // keep in-memory for consistency
		return false
	}
	t.logger.Debugf("Persisted rotated refresh token after %s", reason)
	return true
}

// lookupCachedRefreshResult returns the cached result for a refresh token hash;
// a Redis-backed hit means another replica refreshed it recently.
func (t *TraefikOidc) lookupCachedRefreshResult(sessionID string) (*TokenResponse, bool) {
	if t.refreshResultCache == nil {
		return nil, false
	}
	key := t.verdictKey(refreshResultCacheKey(sessionID))
	v, ok := t.refreshResultCache.Get(key)
	if !ok {
		return nil, false
	}
	// Only this process can store a *TokenResponse; a value from a shared backend
	// must carry this deployment's seal.
	switch val := v.(type) {
	case *TokenResponse:
		return val, true
	case string:
		return openRefreshResult(t.refreshSealKey, key, val)
	}
	return nil, false
}

// cacheRefreshResult caches the response under the refresh token hash for
// refreshResultCacheTTL.
func (t *TraefikOidc) cacheRefreshResult(sessionID string, resp *TokenResponse) {
	if t.refreshResultCache == nil || resp == nil {
		return
	}
	key := t.verdictKey(refreshResultCacheKey(sessionID))
	if len(t.refreshSealKey) == 0 {
		t.refreshResultCache.Set(key, resp, refreshResultCacheTTL)
		return
	}
	sealed, err := sealRefreshResult(t.refreshSealKey, key, resp)
	if err != nil {
		t.logger.Errorf("Failed to seal refresh result: %v", err)
		return
	}
	t.refreshResultCache.Set(key, sealed, refreshResultCacheTTL)
}

// instanceCacheKey scopes a key in a cache shared by every instance to this
// instance's issuer|client|audience; an empty namespace leaves it unchanged.
func (t *TraefikOidc) instanceCacheKey(key string) string {
	if ns := t.tokenCache.Namespace(); ns != "" {
		return ns + "|" + key
	}
	return key
}

// verdictKey is instanceCacheKey for results that depend on the TLS trust.
// Revocations use instanceCacheKey, so every trust setting honors them.
func (t *TraefikOidc) verdictKey(key string) string {
	return t.trustID + t.instanceCacheKey(key)
}

// isTokenBlacklisted checks the signed content, which every signature text of
// one JWT shares, then the raw token that older builds write.
func (t *TraefikOidc) isTokenBlacklisted(token string) bool {
	if t.tokenBlacklist == nil {
		return false
	}
	for _, key := range revocationLookupKeys(token) {
		if b, ok := t.tokenBlacklist.Get(key); ok && b != nil {
			return true
		}
	}
	return false
}

// signedContentKey names a JWT by its header and payload. It is "" for other
// tokens: an opaque format can share its first two parts between tokens.
func signedContentKey(token string) string {
	if !strings.HasPrefix(token, "ey") || strings.Count(token, ".") != 2 {
		return ""
	}
	sum := sha256.Sum256([]byte(token[:strings.LastIndexByte(token, '.')]))
	return "jws:" + hex.EncodeToString(sum[:])
}

// revocationLookupKeys lists the names a revocation of token can have. A record
// of an older build holds one raw spelling, so the canonical signature text and
// the second ECDSA signature are names too.
func revocationLookupKeys(token string) []string {
	signed := signedContentKey(token)
	if signed == "" {
		return []string{token}
	}
	keys := []string{signed, token}
	cut := strings.LastIndexByte(token, '.') + 1
	sig, err := base64.RawURLEncoding.DecodeString(token[cut:])
	if err != nil {
		return keys
	}
	if canonical := token[:cut] + base64.RawURLEncoding.EncodeToString(sig); canonical != token {
		keys = append(keys, canonical)
	}
	if twin := negatedECDSASignature(sig); twin != nil {
		keys = append(keys, token[:cut]+base64.RawURLEncoding.EncodeToString(twin))
	}
	return keys
}

// negatedECDSASignature returns (r, n-s) for an ES256, ES384 or ES512
// signature, and nil for other lengths. RSA signatures are longer.
func negatedECDSASignature(sig []byte) []byte {
	var curve elliptic.Curve
	switch len(sig) {
	case 64:
		curve = elliptic.P256()
	case 96:
		curve = elliptic.P384()
	case 132:
		curve = elliptic.P521()
	default:
		return nil
	}
	half := len(sig) / 2
	s := new(big.Int).Sub(curve.Params().N, new(big.Int).SetBytes(sig[half:]))
	if s.Sign() <= 0 {
		return nil
	}
	out := make([]byte, len(sig))
	copy(out, sig[:half])
	s.FillBytes(out[half:])
	return out
}

// isJTIBlacklisted checks the instance-scoped jti key, then the legacy bare
// key, because a jti is unique only per issuer.
func (t *TraefikOidc) isJTIBlacklisted(jti string) bool {
	if t.tokenBlacklist == nil {
		return false
	}
	if scoped := t.instanceCacheKey(jti); scoped != jti {
		if b, ok := t.tokenBlacklist.Get(scoped); ok && b != nil {
			return true
		}
	}
	b, ok := t.tokenBlacklist.Get(jti)
	return ok && b != nil
}

// refreshResultCacheKey namespaces refresh-result entries inside the shared
// cache namespace.
func refreshResultCacheKey(sessionID string) string {
	return "rt-result:" + sessionID
}

// refreshResultCacheTTL is long enough for a sibling replica to see the result and
// short enough not to re-serve a stale token.
const refreshResultCacheTTL = 5 * time.Second

// dropCachedVerdicts forgets what was cached about token.
func (t *TraefikOidc) dropCachedVerdicts(token string) {
	t.tokenCache.Delete(token)

	// Opaque tokens have no jti, so also evict their cached introspection verdict.
	if t.introspectionCache != nil {
		t.introspectionCache.Delete(t.introspectionKey(token))
	}
}

// RevokeToken revokes a token locally: a JWT by signed content and jti, others by
// text.
func (t *TraefikOidc) RevokeToken(token string) {
	t.dropCachedVerdicts(token)

	d := blacklistDuration(token)

	if jwt, err := parseJWT(token); err == nil {
		if jti, ok := jwt.Claims["jti"].(string); ok && jti != "" {
			if t.tokenBlacklist != nil {
				t.tokenBlacklist.Set(t.instanceCacheKey(jti), true, d)
				t.logger.Debugf("Locally revoked token JTI %s (added to blacklist)", jti)
			}
		}
	}

	if t.tokenBlacklist != nil {
		name := signedContentKey(token)
		if name == "" {
			name = token
		}
		t.tokenBlacklist.Set(name, true, d)
		t.logger.Debugf("Locally revoked token (added to blacklist)")
	}
}

// tokenExpiryUnix returns the exp claim of a JWT in any numeric form.
func tokenExpiryUnix(token string) (int64, bool) {
	jwt, err := parseJWT(token)
	if err != nil {
		return 0, false
	}
	switch v := jwt.Claims["exp"].(type) {
	case float64:
		return int64(v), true
	case float32:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return n, true
	case int64:
		return v, true
	case int:
		return int64(v), true
	}
	return 0, false
}

// blacklistDuration covers the token's remaining lifetime (a shorter entry would
// let it be re-presented), with a 24h floor.
func blacklistDuration(token string) time.Duration {
	const minTTL = 24 * time.Hour
	if exp, ok := tokenExpiryUnix(token); ok {
		untilExp := time.Until(time.Unix(exp, 0))
		if untilExp > minTTL {
			return untilExp
		}
	}
	return minTTL
}

// revocationRequestTimeout bounds each provider revocation call made from
// handleLogout, so a hanging endpoint cannot hold the logout redirect.
const revocationRequestTimeout = 3 * time.Second

// ErrRevocationEndpointNotConfigured means no revocation endpoint is discovered or
// configured. It is normal; callers skip it instead of logging.
var ErrRevocationEndpointNotConfigured = errors.New("token revocation endpoint is not configured or discovered")

// RevokeTokenWithProvider posts the token to the revocation endpoint. tokenType
// is "access_token" or "refresh_token".
func (t *TraefikOidc) RevokeTokenWithProvider(token, tokenType string) error {
	t.metadataMu.RLock()
	revocationURL := t.revocationURL
	t.metadataMu.RUnlock()

	if revocationURL == "" {
		return ErrRevocationEndpointNotConfigured
	}
	t.logger.Debugf("Attempting to revoke token (type: %s) with provider at %s", tokenType, revocationURL)

	// tokenURL is the private_key_jwt audience (RFC 7523 §3).
	t.metadataMu.RLock()
	tokenURL := t.tokenURL
	t.metadataMu.RUnlock()

	// DCR (performDynamicClientRegistration) rewrites these concurrently.
	t.metadataMu.RLock()
	clientID := t.clientID
	clientSecret := t.clientSecret
	clientAuthMethod := t.clientAuthMethod
	clientAssertion := t.clientAssertion
	issuerURL := t.issuerURL
	t.metadataMu.RUnlock()

	data := url.Values{
		"token":           {token},
		"token_type_hint": {tokenType},
	}
	// client_id goes in the body except for client_secret_basic, where it is in the
	// Authorization header (RFC 6749 §2.3.1).
	if clientAuthMethod != "client_secret_basic" || clientAssertion != nil {
		data.Set("client_id", clientID)
	}

	useBasicAuth := false
	if clientAssertion != nil {
		assertion, err := clientAssertion.Sign(tokenURL, clientID)
		if err != nil {
			return fmt.Errorf("failed to sign client assertion: %w", err)
		}
		data.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		data.Set("client_assertion", assertion)
	} else if clientAuthMethod == "client_secret_basic" {
		useBasicAuth = true
	} else {
		data.Set("client_secret", clientSecret)
	}

	ctx, cancel := context.WithTimeout(context.Background(), revocationRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", revocationURL, strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("failed to create token revocation request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasicAuth {
		setOAuthBasicAuth(req, clientID, clientSecret)
	}

	// Send the request with circuit breaker protection if available
	var resp *http.Response
	if t.errorRecoveryManager != nil {
		serviceName := fmt.Sprintf("token-revocation-%s", issuerURL)
		err = t.errorRecoveryManager.ExecuteWithRecovery(ctx, serviceName, func() error {
			var reqErr error
			resp, reqErr = t.httpClient.Do(req) //nolint:bodyclose // Body is closed in defer after error check
			if reqErr != nil && resp != nil && resp.Body != nil {
				_ = resp.Body.Close() // Safe to ignore: closing body on error
			}
			return reqErr
		})
	} else {
		resp, err = t.httpClient.Do(req)
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close() // Safe to ignore: closing body on error
		}
		return fmt.Errorf("failed to send token revocation request: %w", err)
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			_, _ = io.Copy(io.Discard, resp.Body) // Safe to ignore: draining body on defer
			_ = resp.Body.Close()                 // Safe to ignore: closing body on defer
		}
	}()

	if resp.StatusCode != http.StatusOK {
		limitReader := io.LimitReader(resp.Body, 1024*10)
		body, _ := io.ReadAll(limitReader) // Safe to ignore: reading error body for diagnostics
		t.logger.Errorf("Token revocation failed with status %d: %s", resp.StatusCode, string(body))
		return fmt.Errorf("token revocation failed with status %d", resp.StatusCode)
	}

	t.logger.Debugf("Token successfully revoked with provider")
	return nil
}

// ExchangeCodeForToken exchanges an authorization code (PKCE verifier if set)
// for tokens. A method so tests can mock it.
func (t *TraefikOidc) ExchangeCodeForToken(ctx context.Context, grantType string, codeOrToken string, redirectURL string, codeVerifier string) (*TokenResponse, error) {
	return t.exchangeTokens(ctx, grantType, codeOrToken, redirectURL, codeVerifier)
}

// GetNewTokenWithRefreshToken runs the refresh grant. A method so tests can mock it.
func (t *TraefikOidc) GetNewTokenWithRefreshToken(refreshToken string) (*TokenResponse, error) {
	return t.getNewTokenWithRefreshToken(refreshToken)
}

// isGoogleProvider reports whether the issuer URL contains "google".
func (t *TraefikOidc) isGoogleProvider() bool {
	t.metadataMu.RLock()
	issuerURL := t.issuerURL
	t.metadataMu.RUnlock()

	return strings.Contains(issuerURL, "google") || strings.Contains(issuerURL, "accounts.google.com")
}

// isUnverifiableAzureAccessToken reports whether a JWT-shaped access token
// matches the Microsoft proprietary format that client applications must not
// validate. Microsoft injects a `nonce` value into the JWT header, signs over
// the SHA256 hash of that nonce, and ships the original nonce on the wire,
// guaranteeing that any standard JWS verifier rejects the signature. This is
// the documented mechanism that keeps access tokens opaque to non-resource
// holders (Microsoft Graph, Azure Management API).
//
// https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
//
// Returns true on parse failure as well — a token we cannot parse should not
// be passed through the verification path that emits ERROR logs.
func (t *TraefikOidc) isUnverifiableAzureAccessToken(token string) bool {
	parsed, err := parseJWT(token)
	if err != nil {
		return true
	}
	_, hasProprietaryNonce := parsed.Header["nonce"]
	return hasProprietaryNonce
}

// isAzureProvider reports whether the issuer URL is a Microsoft Entra domain.
func (t *TraefikOidc) isAzureProvider() bool {
	t.metadataMu.RLock()
	issuerURL := t.issuerURL
	t.metadataMu.RUnlock()

	return strings.Contains(issuerURL, "login.microsoftonline.com") ||
		strings.Contains(issuerURL, "sts.windows.net") ||
		strings.Contains(issuerURL, "login.windows.net")
}

// startTokenCleanup registers the singleton cleanup task for the token cache, JWK
// cache and session chunks.
func (t *TraefikOidc) startTokenCleanup() {
	if t == nil {
		return
	}

	rm := GetResourceManager()
	taskName := "singleton-token-cleanup"

	tokenCache := t.tokenCache
	jwkCache := t.jwkCache
	sessionManager := t.sessionManager
	logger := t.logger

	// Fast interval only under real "go test": Yaegi makes isTestMode() true in
	// production, which would tick at 20 Hz for no-op cleanups.
	cleanupInterval := 1 * time.Minute
	if isTestMode() && runtime.Compiler != "yaegi" {
		cleanupInterval = 50 * time.Millisecond
	}

	cleanupFunc := func() {
		if logger != nil && !isTestMode() {
			logger.Debug("Starting token cleanup cycle")
		}
		if tokenCache != nil {
			tokenCache.Cleanup()
		}
		if jwkCache != nil {
			jwkCache.Cleanup()
		}
		if sessionManager != nil {
			sessionManager.PeriodicChunkCleanup()
			if logger != nil && !isTestMode() {
				logger.Debug("Running session health monitoring")
			}
		}
	}

	err := rm.RegisterBackgroundTask(taskName, cleanupInterval, cleanupFunc)
	if err != nil {
		logger.Errorf("Failed to register token cleanup task: %v", err)
		return
	}

	if !rm.IsTaskRunning(taskName) {
		if err := rm.StartBackgroundTask(taskName); err != nil {
			logger.Errorf("Failed to start background task: %v", err)
		} else {
			logger.Debug("Started singleton token cleanup task")
		}
	} else {
		logger.Debug("Token cleanup task already running, skipping duplicate")
	}
}

// extractGroupsAndRoles reads the group and role claims of an ID token. Use
// extractGroupsAndRolesFromClaims when the claims are already parsed.
func (t *TraefikOidc) extractGroupsAndRoles(idToken string) ([]string, []string, error) {
	claims, err := t.extractClaimsFunc(idToken)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to extract claims: %w", err)
	}
	return t.extractGroupsAndRolesFromClaims(claims)
}

// stringListFromClaim converts a claim to []string. It accepts a list or a single
// string, since providers send either.
func stringListFromClaim(value interface{}) ([]string, bool) {
	switch v := value.(type) {
	case string:
		return []string{v}, true
	case []string:
		return v, true
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			// Numbers are stringified; maps and nested arrays are skipped.
			if s, ok := claimScalarString(item); ok {
				out = append(out, s)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

// extractGroupsAndRolesFromClaims is the hot-path variant for parsed claims.
func (t *TraefikOidc) extractGroupsAndRolesFromClaims(claims map[string]interface{}) ([]string, []string, error) {
	var groups []string
	var roles []string

	if groupsClaim, exists := claims[t.groupClaimName]; exists {
		if groupsSlice, ok := stringListFromClaim(groupsClaim); ok {
			groups = append(groups, groupsSlice...)
			for _, groupStr := range groupsSlice {
				t.logger.Debugf("Found group from %s claim: %s", t.groupClaimName, groupStr)
			}
		}
		// A malformed or null claim is empty, not an error: it must not suppress roles.
	}

	if rolesClaim, exists := claims[t.roleClaimName]; exists {
		if rolesSlice, ok := stringListFromClaim(rolesClaim); ok {
			roles = append(roles, rolesSlice...)
			for _, roleStr := range rolesSlice {
				t.logger.Debugf("Found role from %s claim: %s", t.roleClaimName, roleStr)
			}
		}
	}

	return groups, roles, nil
}
