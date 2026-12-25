package traefikoidc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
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

// sessionLoginIDKey holds a random id drawn at login in mainSession.Values. It
// survives refresh, so every copy of one login shares it.
const sessionLoginIDKey = "login_id"

// startLogin marks session as a new login.
func (t *TraefikOidc) startLogin(session *SessionData) error {
	id, err := generateSecureRandomString(16)
	if err != nil {
		return err
	}
	loginContext := t.loginContext()
	session.sessionMutex.Lock()
	defer session.sessionMutex.Unlock()
	session.mainSession.Values[sessionLoginIDKey] = id
	session.mainSession.Values[sessionContextKey] = loginContext
	session.dirty = true
	return nil
}

// loginIdentity names the login behind the session. Sessions created without a
// login id are named by creation time and user, which refresh also keeps.
func (sd *SessionData) loginIdentity() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	if id, ok := sd.mainSession.Values[sessionLoginIDKey].(string); ok && id != "" {
		return id
	}
	createdAt, user := sd.getCreatedAtUnsafe(), sd.getUserIdentifierUnsafe()
	if createdAt == 0 || user == "" {
		return ""
	}
	return strconv.FormatInt(createdAt, 10) + ":" + user
}

// markSessionLoggedOut rejects every copy of the session's login, including
// older cookies whose tokens are not in the blacklist.
func (t *TraefikOidc) markSessionLoggedOut(session *SessionData) {
	id := session.loginIdentity()
	if id == "" || t.sessionInvalidationCache == nil {
		return
	}
	ttl := sessionInvalidationTTL
	if t.sessionManager != nil && t.sessionManager.sessionMaxAge >= ttl {
		ttl = t.sessionManager.sessionMaxAge + time.Hour
	}
	t.sessionInvalidationCache.Set(t.buildSessionInvalidationKey("logout", id), time.Now().Unix(), ttl)
}

func (t *TraefikOidc) sessionLoggedOut(session *SessionData) bool {
	if t.sessionInvalidationCache == nil {
		return false
	}
	id := session.loginIdentity()
	if id == "" {
		return false
	}
	_, found := t.sessionInvalidationCache.Get(t.buildSessionInvalidationKey("logout", id))
	return found
}

// sessionContextKey holds the fingerprint of the OIDC setup that logged the
// session in. Instances with an identical setup share sessions.
const sessionContextKey = "login_ctx"

func (t *TraefikOidc) loginContext() string {
	clientID, _, _, audience, _ := t.clientCredentials()
	sum := sha256.Sum256([]byte(strconv.Quote(t.providerURL) + strconv.Quote(clientID) +
		strconv.Quote(audience) + strconv.Quote(t.userIdentifierClaim)))
	return hex.EncodeToString(sum[:16])
}

// foreignSession reports whether another OIDC setup logged the session in.
// Sessions without a fingerprint rely on token verification alone.
func (t *TraefikOidc) foreignSession(session *SessionData) bool {
	session.sessionMutex.RLock()
	ctx, _ := session.mainSession.Values[sessionContextKey].(string)
	active := session.getAuthenticatedUnsafe() || session.getRefreshTokenUnsafe() != ""
	session.sessionMutex.RUnlock()
	return active && ctx != "" && ctx != t.loginContext()
}

// sessionRejected reports whether this instance must neither serve nor refresh
// the session.
func (t *TraefikOidc) sessionRejected(session *SessionData) bool {
	return t.foreignSession(session) || t.sessionLoggedOut(session) || t.sessionMayBeRevoked(session)
}

// revocationStore is a cache that reports revocations it could not keep.
type revocationStore interface {
	LostBefore() int64
}

// revocationFloor returns the time up to which a revocation may be missing, or
// 0. Logins and tokens from before it are refused.
func (t *TraefikOidc) revocationFloor() int64 {
	var floor int64
	for _, cache := range []CacheInterface{t.tokenBlacklist, t.sessionInvalidationCache} {
		if store, ok := cache.(revocationStore); ok {
			if lost := store.LostBefore(); lost > floor {
				floor = lost
			}
		}
	}
	return floor
}

func (t *TraefikOidc) sessionMayBeRevoked(session *SessionData) bool {
	floor := t.revocationFloor()
	if floor == 0 {
		return false
	}
	session.sessionMutex.RLock()
	defer session.sessionMutex.RUnlock()
	active := session.getAuthenticatedUnsafe() || session.getRefreshTokenUnsafe() != ""
	return active && session.getCreatedAtUnsafe() <= floor
}
