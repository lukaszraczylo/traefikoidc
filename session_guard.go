package traefikoidc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// streamVerdictTTL bounds how long an expired but authentic token skips a new
// signature verification.
const streamVerdictTTL = 5 * time.Minute

// streamTokensValid reports whether the session's tokens are unrevoked and
// authentic for this instance. It follows the per-provider token choice of the
// normal path but accepts an expired token, so that long streams can reconnect.
func (t *TraefikOidc) streamTokensValid(session *SessionData) bool {
	rs := (&requestState{}).captureSession(session)
	if t.isTokenBlacklisted(rs.accessToken) || t.isTokenBlacklisted(rs.idToken) || t.isTokenBlacklisted(rs.refreshToken) {
		return false
	}

	azure := t.isAzureProvider()
	jwtAccess := strings.Count(rs.accessToken, ".") == 2
	azureUnverifiable := azure && jwtAccess && t.isUnverifiableAzureAccessToken(rs.accessToken)

	if jwtAccess && !azureUnverifiable {
		err := t.verifyIgnoringExpiry(rs.accessToken)
		if azure {
			return err == nil || (rs.idToken != "" && t.verifyIgnoringExpiry(rs.idToken) == nil)
		}
		wrongAudience := err != nil && errors.Is(err, errInvalidAudience)
		if wrongAudience && t.strictAudienceValidation {
			return false
		}
		if rs.idToken != "" {
			return t.verifyIgnoringExpiry(rs.idToken) == nil
		}
		return err == nil || (wrongAudience && t.accessTokenUnexpired(rs.accessToken))
	}

	if !azure && !jwtAccess && rs.accessToken != "" && t.allowOpaqueTokens && !t.streamOpaqueAllowed(rs) {
		return false
	}
	if rs.idToken != "" {
		return t.verifyIgnoringExpiry(rs.idToken) == nil
	}
	return azureUnverifiable && t.accessTokenUnexpired(rs.accessToken)
}

// streamOpaqueAllowed introspects an opaque access token. An inactive answer
// does not say why, so it counts as revocation only before the token's expiry.
func (t *TraefikOidc) streamOpaqueAllowed(rs *requestState) bool {
	err := t.validateOpaqueToken(rs.accessToken)
	if err == nil {
		return true
	}
	// Plain assertion, not errors.As: see validateStandardTokensRS.
	_, isHTTPError := err.(*HTTPError)
	msg := err.Error()
	if !isHTTPError && (strings.Contains(msg, "token is not active") ||
		strings.Contains(msg, "revoked") ||
		strings.Contains(msg, "token has expired")) {
		expiresAt := rs.accessTokenExpiresAt
		if expiresAt == 0 {
			expiresAt, _ = tokenExpiryUnix(rs.idToken)
		}
		return expiresAt > 0 && time.Now().Unix() >= expiresAt
	}
	return !t.requireTokenIntrospection
}

// verifyIgnoringExpiry verifies token and treats expiry as success. jwt.Verify
// checks signature, issuer and audience before exp.
func (t *TraefikOidc) verifyIgnoringExpiry(token string) error {
	sum := sha256.Sum256([]byte(token))
	key := t.instanceCacheKey("stream-expired:" + hex.EncodeToString(sum[:]))
	if t.tokenTypeCache != nil {
		if _, ok := t.tokenTypeCache.Get(key); ok {
			return nil
		}
	}
	err := t.verifyToken(token)
	if err != nil && strings.Contains(err.Error(), "token has expired") {
		if t.tokenTypeCache != nil {
			t.tokenTypeCache.Set(key, true, streamVerdictTTL)
		}
		return nil
	}
	return err
}
