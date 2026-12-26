// Package traefikoidc provides OIDC authentication middleware for Traefik.
// This file contains token management functionality including verification,
// caching, refresh, and provider-specific validation logic.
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

// ErrRateLimitExceeded is returned by verifyTokenWithOpts when the shared
// per-instance token-origin rate limiter is exhausted. Callers (e.g.
// handleCallback) surface it as HTTP 429 + Retry-After rather than a
// generic 500, so burst-driven throttling is not reported as a server error.
var ErrRateLimitExceeded = errors.New("request rate limit exceeded")

// VerifyToken verifies the validity of an ID token or access token.
// It performs comprehensive validation including format checks, blacklist verification,
// signature validation using JWKs, and standard claims validation. It also caches
// successfully verified tokens to avoid repeated verification.
// Parameters:
//   - token: The JWT token string to verify.
//
// Returns:
//   - An error if verification fails (e.g., blacklisted token, invalid format,
//     signature failure, or claims error), nil if verification succeeds.
//
//nolint:gocognit,gocyclo // Complex token verification logic requires multiple security checks
func (t *TraefikOidc) VerifyToken(token string) error {
	return t.verifyTokenWithOpts(token)
}

// clientCredentials returns a consistent snapshot of the client credential
// fields under metadataMu. DCR (performDynamicClientRegistration, main.go)
// can rewrite clientID/clientSecret/audience at runtime under metadataMu.Lock,
// so every request-path reader must snapshot these fields under RLock rather
// than read them directly (which would be a data race) (R137).
func (t *TraefikOidc) clientCredentials() (clientID, clientSecret, clientAuthMethod, audience string, clientAssertion *ClientAssertionSigner) {
	t.metadataMu.RLock()
	defer t.metadataMu.RUnlock()
	return t.clientID, t.clientSecret, t.clientAuthMethod, t.audience, t.clientAssertion
}

// verifyTokenWithOpts runs the full token verification pipeline used by both
// the cookie path and the bearer path.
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

	// Hot-path fast-return: a previously-verified token has already passed
	// signature, claims, and replay checks. Skipping the parseJWT cost here
	// matters under bursty traffic (e.g. 10+ concurrent panel requests on
	// every Grafana dashboard refresh) where the same token is validated
	// dozens of times per second by validateStandardTokens.
	if t.tokenCache != nil {
		if claims, exists := t.tokenCache.Get(token); exists && len(claims) > 0 {
			// A cached hit normally short-circuits the parse, but it must
			// still reject a token whose JTI has been blacklisted: a
			// rotated token that shares this cached string's JTI (IdP JTI
			// reuse) but was revoked under a different raw value would
			// otherwise keep returning "valid" until the cache TTL, while
			// every cold presentation of it is rejected (R148).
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

	// Only check JTI blacklist for tokens that aren't already in the cache
	// This is for FIRST-TIME validation to detect replay attacks. This Get
	// is ALWAYS active, on both the cookie and bearer paths.
	if jti, ok := parsedJWT.Claims["jti"].(string); ok && jti != "" {
		// Skip JTI blacklist check if replay detection is disabled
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

	// Charged after verification: the limiter is shared, so a token that fails
	// must not spend it.
	if !t.limiter.Allow() {
		return fmt.Errorf("%w", ErrRateLimitExceeded)
	}

	t.cacheVerifiedToken(token, jwt.Claims)

	// R36 correction (FIX-17): this used to write the JTI into a shared
	// shardedReplayCache here, with a comment claiming that cache was "the
	// store jwt.Verify consults for genuine replay detection". That was
	// false: the only reader of that cache was jwt.Verify's replay branch,
	// and the only non-test caller of jwt.Verify (VerifyJWTSignatureAndClaims,
	// above) always disabled that branch, so it never ran on any production
	// request path. The write was therefore pure overhead: an exclusive
	// mutex lock on every cache-miss verification, for a cache nothing in
	// production read. Both the write and the dead branch it fed have since
	// been removed outright, rather than wired into a live check; JTI-based
	// revocation on this path is still enforced above via
	// t.tokenBlacklist.Get(jti). The one live JTI replay check left in the
	// codebase is backchannel logout (logout.go), independent of this path.

	return nil
}

// verifyToken is a convenience wrapper for token verification.
// It delegates to the configured token verifier interface.
// Parameters:
//   - token: The token string to verify.
//
// Returns:
//   - The result of calling t.tokenVerifier.VerifyToken(token).
func (t *TraefikOidc) verifyToken(token string) error {
	return t.tokenVerifier.VerifyToken(token)
}

// cacheVerifiedToken stores a successfully verified token and its claims in the cache.
// The token is cached until its expiration time to avoid repeated verification.
// Parameters:
//   - token: The verified token string to cache.
//   - claims: The map of claims extracted from the verified token.
func (t *TraefikOidc) cacheVerifiedToken(token string, claims map[string]interface{}) {
	// Defense-in-depth (F1/R133): a concurrent RevokeToken may have
	// blacklisted this token (raw or jti) after we passed the top-of-
	// verify blacklist check but before we cache. Do not re-populate
	// the verified-cache with a revoked token.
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
	// Do not cache an already-expired token under a negative TTL. Via the
	// ClockSkewToleranceFuture leeway an expired-then-verified token can
	// reach here; a negative TTL entry would sit in the cache as dead
	// weight (only swept by the periodic cleanup) and its ExpiresAt
	// would already be past, so every hit would re-verify anyway (R153).
	if duration > 0 {
		t.tokenCache.Set(token, claims, duration)
	}
}

// detectTokenType efficiently detects whether a token is an ID token or access token.
// It uses caching to avoid re-detection and optimizes the detection order for performance.
// Parameters:
//   - jwt: The parsed JWT structure containing header and claims.
//   - token: The raw token string for cache key generation.
//
// Returns:
//   - true if the token is an ID token, false if it's an access token.
//
//nolint:gocognit,gocyclo // Complex token type detection with multiple provider-specific checks
func (t *TraefikOidc) detectTokenType(jwt *JWT, token string) bool {
	// Key on a hash of the FULL token. The first 32 characters of a JWT are
	// only the base64url-encoded header, which is identical for every token
	// sharing the same alg+kid, so distinct tokens (e.g. an ID token and an
	// access token from the same issuer) would otherwise collide on the cache
	// key and be mis-classified.
	sum := sha256.Sum256([]byte(token))
	cacheKey := t.verdictKey(hex.EncodeToString(sum[:]))

	// Snapshot clientID under metadataMu: DCR rewrites it at runtime (R137).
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
			// Check array audience - treat as ID token if client_id is
			// present anywhere in the array. OIDC ID tokens legitimately
			// carry multiple aud entries (e.g. [clientID, API-resource])
			// in multi-audience setups; insisting on client_id being the
			// SOLE audience misclassified such ID tokens as access tokens
			// and then validated them against the broader 'audience'
			// config instead of clientID, rejecting valid logins.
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

// VerifyJWTSignatureAndClaims verifies JWT signature using provider's public keys and validates standard claims.
// It retrieves the appropriate public key from the JWKS cache, verifies the token signature,
// and validates standard OIDC claims like issuer, audience, and expiration.
// Parameters:
//   - jwt: The parsed JWT structure containing header and claims.
//   - token: The raw token string for signature verification.
//
// Returns:
//   - An error if verification fails (e.g., JWKS retrieval failed, no matching key,
//     signature verification failed, standard claim validation failed), nil if successful.
func (t *TraefikOidc) VerifyJWTSignatureAndClaims(jwt *JWT, token string) error {
	t.safeLogDebugf("Verifying JWT signature and claims")

	// Read jwksURL with RLock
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
		// The signature failed against the (possibly stale) cached key. The
		// provider may have rotated its signing keys in place, reusing the
		// same kid (R109): refresh the JWKS once and retry before failing,
		// otherwise a freshly-rotated token is rejected for up to the JWKS
		// cache TTL while the stale key remains cached.
		if freshKey, ferr := t.jwkCache.getPublicKeyFresh(context.Background(), jwksURL, kid, t.httpClient); ferr == nil {
			if verr := verifySignatureWithKey(token, freshKey, alg); verr == nil {
				err = nil
			}
		}
		if err != nil {
			if !t.suppressDiagnosticLogs {
				// Microsoft Graph access tokens carry a `nonce` JWT header and are
				// signed in a proprietary form Microsoft documents as unverifiable
				// by client applications. They reach this path only when the
				// per-provider classifier (validateAzureTokens) didn't catch them,
				// so log at debug to keep the error stream actionable while still
				// surfacing the cause for diagnostics.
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

	// Determine expected audience
	// Snapshot audience/clientID under metadataMu: DCR rewrites them at
	// runtime (R137).
	clientID, _, _, audience, _ := t.clientCredentials()
	expectedAudience := audience // Default to configured audience
	if isIDToken {
		if t.strictAudienceValidation && audience != "" && audience != clientID {
			// R163: strictAudienceValidation's reject-mismatch promise must
			// not be silently bypassed by the ID-token classification.
			// detectTokenType treats any token whose aud contains clientID
			// as an ID token, which would validate it against clientID
			// alone — so a token carrying only clientID (and not the
			// configured audience) always passed the audience check and
			// strict mode never rejected it. When an explicit, distinct
			// audience is configured and strict mode is on, enforce the
			// configured audience even for such tokens.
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

	// Read issuerURL with RLock
	t.metadataMu.RLock()
	issuerURL := t.issuerURL
	t.metadataMu.RUnlock()

	// JWT.Verify performs no replay detection (FIX-17 removed that branch
	// entirely, since the sole production caller here always disabled it).
	// JTI-based revocation on this path is enforced separately, above in
	// verifyTokenWithOpts, via tokenBlacklist.Get(jti).
	if err := jwt.Verify(issuerURL, expectedAudience); err != nil {
		return fmt.Errorf("standard claim verification failed: %w", err)
	}

	return nil
}

// refreshToken attempts to refresh authentication tokens using the refresh token.
// It handles provider-specific refresh logic, validates new tokens, updates the session,
// and includes concurrency protection to prevent race conditions.
// Parameters:
//   - rw: The HTTP response writer.
//   - req: The HTTP request context.
//   - session: The session data containing the refresh token.
//
// Returns:
//   - true if refresh succeeded and session was updated, false if refresh failed,
//     a concurrency conflict was detected, or saving the session failed.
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

	// A logout must not be undone by a provider that still honors the token.
	// The IdP check must run first: the refresh replaces the sid and sub source.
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
	// Bind the refreshed token's identity to the one the session already
	// holds (granted at callback after email gate + isAllowedUser). A
	// refreshed ID token carrying a different subject must not silently
	// substitute the user identity mid-session (R106).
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

	// Guard against persisting an empty access token: validateStandardTokensRS
	// treats a stored empty access token (with a refresh token present) as
	// "needs refresh", which would make every subsequent request re-trigger
	// a refresh (an infinite refresh loop). Keep the previous tokens.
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
		// Reset authentication state since we couldn't persist it. Also
		// clear the just-rotated tokens: the old refresh token was already
		// consumed by the IdP (rotation), so leaving the new ones in
		// memory would be a half-rotated session that is flagged
		// unauthenticated yet still carries a fresh refresh token.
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
	// Clear CSRF tokens as well to prevent any replay attacks
	session.SetCSRF("")
	session.SetNonce("")
	session.SetCodeVerifier("")
	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("Failed to clear session: %v", err)
	}
}

// coordinatedTokenRefresh routes a refresh-token grant through the
// RefreshCoordinator so that concurrent requests sharing the same refresh
// token coalesce into a single upstream call. This prevents the thundering
// herd that yields invalid_grant when the IdP rotates refresh tokens.
//
// Falls back to a direct call when the coordinator is nil, which only
// happens in tests that build TraefikOidc literals without going through
// NewWithContext.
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
			// Cross-replica dedup. The in-process coordinator already
			// collapses concurrent grants on this pod; this Redis-backed
			// short-TTL cache covers the (rare) case of a failover or
			// load-balancer reroute mid-refresh, where two pods would
			// otherwise both POST the same refresh_token to the IdP.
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

// lookupCachedRefreshResult returns a previously-stored TokenResponse for the
// given refresh-token hash, if one exists and is still within its short TTL.
// The cache wraps the universal cache, which is Redis-backed in production -
// so a "hit" here means another Traefik replica refreshed this same token
// within the last few seconds.
// persistRotatedRefreshToken saves a refresh token the IdP just rotated during
// a token exchange, so the session is never left holding a token the exchange
// already consumed. Rotation IdPs (Zitadel, Authentik, Auth0, ...) invalidate
// the presented refresh token on every successful exchange regardless of which
// downstream validation gate (ID token absent, verification failure,
// identifier mismatch, empty access token) subsequently rejects the response.
// If the rotated token were not persisted, the next refresh would present the
// now-consumed token and hit invalid_grant, forcing a full logout.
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

func (t *TraefikOidc) lookupCachedRefreshResult(sessionID string) (*TokenResponse, bool) {
	if t.refreshResultCache == nil {
		return nil, false
	}
	key := t.verdictKey(refreshResultCacheKey(sessionID))
	v, ok := t.refreshResultCache.Get(key)
	if !ok {
		return nil, false
	}
	// Only this process can put a *TokenResponse here. Anything read from a
	// shared backend must carry this deployment's seal.
	switch val := v.(type) {
	case *TokenResponse:
		return val, true
	case string:
		return openRefreshResult(t.refreshSealKey, key, val)
	}
	return nil, false
}

// cacheRefreshResult stores the new TokenResponse under the refresh-token
// hash for a short window. TTL is intentionally tight: the rotated refresh
// token cannot be re-presented to the IdP, and any peer waiting longer than
// this window has almost certainly given up via its own coordinator timeout.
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

// refreshResultCacheTTL bounds how long a peer can lean on the dedup cache.
// Long enough for a sibling replica to observe the result, short enough that
// a stale entry never re-supplies a token after the IdP has already moved on.
const refreshResultCacheTTL = 5 * time.Second

// dropCachedVerdicts forgets what was cached about token.
func (t *TraefikOidc) dropCachedVerdicts(token string) {
	t.tokenCache.Delete(token)

	// Evict any cached positive introspection result so a revoked OPAQUE
	// access token (which carries no jti and is therefore not covered by
	// the JTI blacklist below) is not still served an "active" verdict
	// from the introspection cache after revocation. Next request
	// re-introspects and sees active=false.
	if t.introspectionCache != nil {
		t.introspectionCache.Delete(t.introspectionKey(token))
	}
}

// RevokeToken revokes a token locally. A JWT is recorded by its signed content
// and its jti, any other token by its text.
// Parameters:
//   - token: The raw token string to revoke locally.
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

// tokenExpiryUnix extracts the numeric exp claim from a JWT, accepting every
// representation a decoder or cache backend may produce (float64, json.Number,
// int). ok is false when the token is not a JWT or carries no usable exp.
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

// blacklistDuration returns how long a revoked token must stay blacklisted.
// A revoked token remains cryptographically valid until its exp, so the
// blacklist must cover the entire remaining validity window — otherwise a
// token with exp more than 24h away could be re-presented (and re-cached)
// after 24h. A 24h floor keeps short-lived or already-expired tokens
// blacklisted for a nominal window.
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

// revocationRequestTimeout bounds each provider-side revocation call made
// synchronously from handleLogout (access token, then refresh token). Before
// FIX-33 the request used context.Background() with no deadline of its own,
// so an unreachable or hanging revocation_endpoint could hold the user's
// logout redirect open indefinitely (bounded only by the shared HTTP
// client's own Timeout, if any was configured).
const revocationRequestTimeout = 3 * time.Second

// ErrRevocationEndpointNotConfigured is returned by RevokeTokenWithProvider
// when the provider has no revocation_endpoint (via discovery or the
// revocationURL config). It is the expected, silent case for most
// deployments: callers that log genuine revocation failures (FIX-33) check
// for it with errors.Is and skip it, rather than logging on every logout.
var ErrRevocationEndpointNotConfigured = errors.New("token revocation endpoint is not configured or discovered")

// RevokeTokenWithProvider revokes a token with the OIDC provider.
// It sends a revocation request to the provider's revocation endpoint
// with proper authentication and error recovery if available.
// Parameters:
//   - token: The token to revoke.
//   - tokenType: The type of token ("access_token" or "refresh_token").
//
// Returns:
//   - An error if the request fails or the provider returns a non-OK status.
func (t *TraefikOidc) RevokeTokenWithProvider(token, tokenType string) error {
	// Read revocationURL with RLock
	t.metadataMu.RLock()
	revocationURL := t.revocationURL
	t.metadataMu.RUnlock()

	if revocationURL == "" {
		return ErrRevocationEndpointNotConfigured
	}
	t.logger.Debugf("Attempting to revoke token (type: %s) with provider at %s", tokenType, revocationURL)

	// Read tokenURL with RLock — used as audience for private_key_jwt (RFC 7523 §3).
	t.metadataMu.RLock()
	tokenURL := t.tokenURL
	t.metadataMu.RUnlock()

	// Snapshot the client credentials and related metadata under metadataMu:
	// DCR (registerWithProvider, main.go) mutates clientID/clientSecret
	// under metadataMu.Lock concurrently with logout-time revocation, so
	// reading them here without the lock would be a data race (R134).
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
	// client_id is sent in the body for every method except client_secret_basic,
	// where it is carried in the Authorization header per RFC 6749 §2.3.1.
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

// ExchangeCodeForToken exchanges an authorization code for tokens.
// This is a wrapper method that delegates to the internal token exchange logic
// while still allowing mocking for tests.
// Parameters:
//   - ctx: The request context.
//   - grantType: The OAuth 2.0 grant type ("authorization_code").
//   - codeOrToken: The authorization code received from the provider.
//   - redirectURL: The redirect URI used in the authorization request.
//   - codeVerifier: The PKCE code verifier (if PKCE is enabled).
//
// Returns:
//   - The token response containing access token, ID token, and refresh token.
//   - An error if the token exchange fails.
func (t *TraefikOidc) ExchangeCodeForToken(ctx context.Context, grantType string, codeOrToken string, redirectURL string, codeVerifier string) (*TokenResponse, error) {
	return t.exchangeTokens(ctx, grantType, codeOrToken, redirectURL, codeVerifier)
}

// GetNewTokenWithRefreshToken refreshes tokens using a refresh token.
// This is a wrapper method that delegates to the internal refresh token logic
// while still allowing mocking for tests.
// Parameters:
//   - refreshToken: The refresh token to use for obtaining new tokens.
//
// Returns:
//   - The token response containing new access token, ID token, and potentially new refresh token.
//   - An error if the refresh fails.
func (t *TraefikOidc) GetNewTokenWithRefreshToken(refreshToken string) (*TokenResponse, error) {
	return t.getNewTokenWithRefreshToken(refreshToken)
}

// isGoogleProvider detects if the configured OIDC provider is Google.
// It checks the issuer URL for Google-specific domains.
// Returns:
//   - true if the provider is Google, false otherwise.
func (t *TraefikOidc) isGoogleProvider() bool {
	// Read issuerURL with RLock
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

// isAzureProvider detects if the configured OIDC provider is Azure AD.
// It checks the issuer URL for Microsoft Azure AD domains.
// Returns:
//   - true if the provider is Azure AD, false otherwise.
func (t *TraefikOidc) isAzureProvider() bool {
	// Read issuerURL with RLock
	t.metadataMu.RLock()
	issuerURL := t.issuerURL
	t.metadataMu.RUnlock()

	return strings.Contains(issuerURL, "login.microsoftonline.com") ||
		strings.Contains(issuerURL, "sts.windows.net") ||
		strings.Contains(issuerURL, "login.windows.net")
}

// startTokenCleanup starts background cleanup goroutines for cache maintenance.
// It runs periodic cleanup of token cache, JWK cache, and session chunks.
// Includes panic recovery to ensure stability.
func (t *TraefikOidc) startTokenCleanup() {
	if t == nil {
		return
	}

	// Use singleton resource manager for token cleanup
	rm := GetResourceManager()
	taskName := "singleton-token-cleanup"

	// Capture values for the cleanup function
	tokenCache := t.tokenCache
	jwkCache := t.jwkCache
	sessionManager := t.sessionManager
	logger := t.logger

	// Only use the fast cleanup interval when actually running under `go test`.
	// runtime.Compiler == "yaegi" makes isTestMode() return true in production
	// (Traefik interprets the plugin via yaegi), which would otherwise pin this
	// ticker to 20 Hz on a real cluster despite tokenCache.Cleanup and
	// jwkCache.Cleanup both being no-ops there.
	cleanupInterval := 1 * time.Minute
	if isTestMode() && runtime.Compiler != "yaegi" {
		cleanupInterval = 50 * time.Millisecond
	}

	// Create cleanup function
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

	// Register as singleton task - will return existing if already registered
	err := rm.RegisterBackgroundTask(taskName, cleanupInterval, cleanupFunc)
	if err != nil {
		logger.Errorf("Failed to register token cleanup task: %v", err)
		return
	}

	// Start the task if not already running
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

// extractGroupsAndRoles extracts group and role information from token claims.
// It parses the configured group/role claims from the supplied ID token.
//
// Most callers should prefer extractGroupsAndRolesFromClaims when claims have
// already been parsed for the request (e.g. via SessionData.GetIDTokenClaims),
// to avoid re-parsing the JWT.
func (t *TraefikOidc) extractGroupsAndRoles(idToken string) ([]string, []string, error) {
	claims, err := t.extractClaimsFunc(idToken)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to extract claims: %w", err)
	}
	return t.extractGroupsAndRolesFromClaims(claims)
}

// stringListFromClaim coerces a claims value into a []string, accepting:
//   - []interface{} of strings (common JSON path)
//   - []string (some decoders emit this directly)
//   - a bare string (single group/role), treated as a 1-element list.
//
// Providers sometimes emit groups/roles as a single string rather than a
// JSON array; rejecting that (as the previous strict []interface{} only
// branch did) meant a valid user holding an allowed group was denied (or
// rendered with an empty identity).
func stringListFromClaim(value interface{}) ([]string, bool) {
	switch v := value.(type) {
	case string:
		return []string{v}, true
	case []string:
		return v, true
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			// Scalar items are stringified (strings and numbers), so a
			// numeric group/role is preserved instead of being silently
			// dropped; composite items (maps, nested arrays) are skipped.
			if s, ok := claimScalarString(item); ok {
				out = append(out, s)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

// extractGroupsAndRolesFromClaims extracts group and role information from
// already-parsed claims. Hot path: callers that have a cached claims map (such
// as SessionData.GetIDTokenClaims) should use this to skip a redundant
// base64+JSON decode of the JWT on every authenticated request.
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
		// A malformed/null group claim (numeric scalar, JSON null) is treated
		// as empty rather than a hard error (R96): one bad claim must not
		// suppress the valid sibling role signal.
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
