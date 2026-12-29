// Package traefikoidc provides OIDC authentication middleware for Traefik.
// This file implements OIDC Back-Channel Logout 1.0 and Front-Channel Logout 1.0.
package traefikoidc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
)

// backchannelLogoutJTIMu guards the fallback Get-then-Set of
// checkAndMarkLogoutJTIProcessed, used when the cache has no atomic SetIfAbsent
// or SetIfAbsent fails other than with ErrSetNXAmbiguous, which is accepted. It
// is process-local: replicas are not coordinated. The
// primary path (CacheInterfaceWrapper, Redis SET NX PX when distributed) needs
// no mutex and holds across replicas.
var backchannelLogoutJTIMu sync.Mutex

const (
	// logoutTokenType is the typ header of a logout token.
	// #nosec G101 -- This is a JWT type claim value from OIDC spec, not a credential
	logoutTokenType = "logout+jwt"

	// sessionInvalidationTTL is the minimum life of an invalidation marker; see
	// invalidationTTL.
	sessionInvalidationTTL = 25 * time.Hour

	// maxFrontchannelMarkers and maxFrontchannelMarkersPerSource cap the sid
	// markers that anonymous front-channel requests may hold at once. A full
	// quota refuses new markers and never removes one, so whoever fills it
	// blocks anonymous front-channel logout until markers expire.
	maxFrontchannelMarkers          = 10000
	maxFrontchannelMarkersPerSource = 500

	// maxSessionIDLength bounds the unauthenticated sid stored in a marker.
	maxSessionIDLength = 512

	// markerPruneInterval limits how often a full quota scans for expiry.
	markerPruneInterval = time.Second

	// markerIPv6PrefixBits groups IPv6 marker sources by /48, a common
	// single-site allocation, so one site's many /64s count as one source.
	markerIPv6PrefixBits = 48
)

// markerQuota bounds the marker keys written for untrusted sources. The zero
// value is ready to use.
type markerQuota struct {
	held      map[string]quotaEntry
	bySrc     map[string]int
	nextPrune time.Time
	mu        sync.Mutex
}

type quotaEntry struct {
	expiresAt time.Time
	source    string
}

// admit reports whether source may write key. A held key is always admitted.
// The empty source has only the total cap.
func (q *markerQuota) admit(source, key string, ttl time.Duration, perSource, total int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.held == nil {
		q.held = make(map[string]quotaEntry)
		q.bySrc = make(map[string]int)
	}
	now := time.Now()
	if e, ok := q.held[key]; ok {
		e.expiresAt = now.Add(ttl)
		q.held[key] = e
		return true
	}
	capped := source != ""
	if (len(q.held) >= total || capped && q.bySrc[source] >= perSource) && !now.Before(q.nextPrune) {
		q.nextPrune = now.Add(markerPruneInterval)
		for k, e := range q.held {
			if now.After(e.expiresAt) {
				q.drop(k, e.source)
			}
		}
	}
	if len(q.held) >= total || capped && q.bySrc[source] >= perSource {
		return false
	}
	q.held[key] = quotaEntry{expiresAt: now.Add(ttl), source: source}
	q.bySrc[source]++
	return true
}

// release stops counting key, once a signed logout token vouches for it.
func (q *markerQuota) release(key string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if e, ok := q.held[key]; ok {
		q.drop(key, e.source)
	}
}

func (q *markerQuota) drop(key, source string) {
	delete(q.held, key)
	q.bySrc[source]--
	if q.bySrc[source] <= 0 {
		delete(q.bySrc, source)
	}
}

// untrustedMarkerStore is a marker cache that meters anonymous writes. The
// quota lives with the cache, which every route shares.
type untrustedMarkerStore interface {
	AdmitUntrusted(source, key string, ttl time.Duration) bool
	ReleaseUntrusted(key string)
}

// frontchannelAllowed reports whether req may write the marker for sid. A
// session cookie for that sid proves the logout and needs no quota.
func (t *TraefikOidc) frontchannelAllowed(req *http.Request, sid string) bool {
	store, ok := t.sessionInvalidationCache.(untrustedMarkerStore)
	if !ok || t.cookieHoldsSID(req, sid) {
		return true
	}
	// Without trustedProxies, or when the address is a proxy itself, one
	// address can stand for every user, so it gets no cap of its own.
	source := ""
	if t.trustedProxies != nil {
		if ip, isProxy := resolveClientSource(req, t.trustedProxies); !isProxy {
			source = prefixKey(ip, markerIPv6PrefixBits)
		}
	}
	return store.AdmitUntrusted(source,
		t.buildSessionInvalidationKey("sid", sid), t.invalidationTTL())
}

func (t *TraefikOidc) cookieHoldsSID(req *http.Request, sid string) bool {
	if !t.hasSessionCookie(req) {
		return false
	}
	session, err := t.sessionManager.GetSession(req)
	if err != nil {
		return false
	}
	defer session.returnToPoolSafely()
	held, _, _ := t.extractSessionInfo(session.GetIDToken())
	return held == sid
}

// LogoutTokenClaims holds the claims of a Back-Channel Logout 1.0 logout token.
type LogoutTokenClaims struct {
	Issuer    string                 `json:"iss"`
	Subject   string                 `json:"sub,omitempty"`
	Audience  interface{}            `json:"aud"` // Can be string or []string
	IssuedAt  int64                  `json:"iat"`
	ExpiresAt int64                  `json:"exp,omitempty"`
	JTI       string                 `json:"jti"`
	Events    map[string]interface{} `json:"events"`
	SessionID string                 `json:"sid,omitempty"`
	Nonce     string                 `json:"nonce,omitempty"` // Must NOT be present
}

// handleBackchannelLogout takes a POSTed logout_token (a JWT from the IdP with
// sid or sub), validates it and invalidates the matching sessions.
func (t *TraefikOidc) handleBackchannelLogout(rw http.ResponseWriter, req *http.Request) {
	t.logger.Debug("Processing backchannel logout request")

	if req.Method != http.MethodPost {
		t.logger.Errorf("Backchannel logout: invalid method %s, expected POST", req.Method)
		http.Error(rw, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := req.ParseForm(); err != nil {
		t.logger.Errorf("Backchannel logout: failed to parse form: %v", err)
		http.Error(rw, "Bad request", http.StatusBadRequest)
		return
	}

	logoutToken := req.FormValue("logout_token")
	if logoutToken == "" {
		// Also try reading from request body as raw JWT
		body, err := io.ReadAll(io.LimitReader(req.Body, 64*1024)) // 64KB limit
		if err == nil && len(body) > 0 {
			logoutToken = string(body)
		}
	}

	if logoutToken == "" {
		t.logger.Error("Backchannel logout: missing logout_token")
		http.Error(rw, "logout_token required", http.StatusBadRequest)
		return
	}

	claims, err := t.validateLogoutToken(logoutToken)
	if err != nil {
		t.logger.Errorf("Backchannel logout: token validation failed: %v", err)
		http.Error(rw, "Invalid logout token", http.StatusBadRequest)
		return
	}

	if err := t.invalidateSession(claims.SessionID, claims.Subject); err != nil {
		t.logger.Errorf("Backchannel logout: failed to invalidate session: %v", err)
		http.Error(rw, "Failed to invalidate session", http.StatusInternalServerError)
		return
	}
	if claims.SessionID != "" {
		if store, ok := t.sessionInvalidationCache.(untrustedMarkerStore); ok {
			store.ReleaseUntrusted(t.buildSessionInvalidationKey("sid", claims.SessionID))
		}
	}

	t.logger.Infof("Backchannel logout: successfully invalidated session (sid=%s, sub=%s)",
		claims.SessionID, claims.Subject)

	// Empty 200, not cacheable, so a proxy cannot replay a stale acknowledgement.
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.WriteHeader(http.StatusOK)
}

// handleFrontchannelLogout takes a GET with iss and sid, usually loaded by the
// IdP in an iframe, and invalidates the session.
func (t *TraefikOidc) handleFrontchannelLogout(rw http.ResponseWriter, req *http.Request) {
	t.logger.Debug("Processing front-channel logout request")

	if req.Method != http.MethodGet {
		t.logger.Errorf("Front-channel logout: invalid method %s, expected GET", req.Method)
		http.Error(rw, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	iss := req.URL.Query().Get("iss")
	sid := req.URL.Query().Get("sid")

	t.metadataMu.RLock()
	expectedIssuer := t.issuerURL
	t.metadataMu.RUnlock()

	// Reject an empty iss too: else anyone who knows a sid could force a logout by
	// omitting it.
	if iss == "" || iss != expectedIssuer {
		t.logger.Errorf("Front-channel logout: issuer validation failed: got %q, expected %q", iss, expectedIssuer)
		http.Error(rw, "Invalid issuer", http.StatusBadRequest)
		return
	}

	if sid == "" {
		t.logger.Error("Front-channel logout: missing sid parameter")
		http.Error(rw, "sid parameter required", http.StatusBadRequest)
		return
	}

	if len(sid) > maxSessionIDLength {
		t.logger.Error("Front-channel logout: sid parameter too long")
		http.Error(rw, "Invalid sid", http.StatusBadRequest)
		return
	}

	if !t.frontchannelAllowed(req, sid) {
		t.logger.Error("Front-channel logout: marker quota full, logout not recorded")
		http.Error(rw, "Logout not recorded", http.StatusServiceUnavailable)
		return
	}

	if err := t.invalidateSession(sid, ""); err != nil {
		t.logger.Errorf("Front-channel logout: failed to invalidate session: %v", err)
		http.Error(rw, "Failed to invalidate session", http.StatusInternalServerError)
		return
	}

	t.logger.Infof("Front-channel logout: successfully invalidated session (sid=%s)", sid)

	// Minimal page for the iframe, not cached.
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	rw.Header().Set("Pragma", "no-cache")
	// Framing must be allowed for front-channel logout.
	rw.Header().Del("X-Frame-Options")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write([]byte("<!DOCTYPE html><html><head><title>Logged Out</title></head><body></body></html>"))
}

// validateLogoutToken verifies signature, issuer, audience and claims of a
// logout token and marks its jti used.
func (t *TraefikOidc) validateLogoutToken(tokenString string) (*LogoutTokenClaims, error) {
	jwt, err := parseJWT(tokenString)
	if err != nil {
		return nil, fmt.Errorf("failed to parse logout token: %w", err)
	}

	if typ, ok := jwt.Header["typ"].(string); ok {
		if typ != "" && typ != logoutTokenType && typ != "JWT" {
			return nil, fmt.Errorf("invalid token type: %s", typ)
		}
	}

	if err := t.verifyLogoutTokenSignature(jwt, tokenString); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	claims := &LogoutTokenClaims{}
	claimsJSON, err := json.Marshal(jwt.Claims)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal claims: %w", err)
	}
	if err := json.Unmarshal(claimsJSON, claims); err != nil {
		return nil, fmt.Errorf("failed to unmarshal claims: %w", err)
	}

	t.metadataMu.RLock()
	expectedIssuer := t.issuerURL
	t.metadataMu.RUnlock()

	if claims.Issuer != expectedIssuer {
		return nil, fmt.Errorf("issuer mismatch: got %s, expected %s", claims.Issuer, expectedIssuer)
	}

	if !t.validateLogoutTokenAudience(claims.Audience) {
		return nil, fmt.Errorf("audience validation failed")
	}

	// iat must be present.
	if claims.IssuedAt == 0 {
		return nil, fmt.Errorf("missing iat claim")
	}
	iatTime := time.Unix(claims.IssuedAt, 0)
	// 10 minutes of age plus 5 of clock skew.
	if time.Since(iatTime) > 15*time.Minute {
		return nil, fmt.Errorf("logout token too old: issued at %v", iatTime)
	}
	if iatTime.After(time.Now().Add(5 * time.Minute)) {
		return nil, fmt.Errorf("logout token issued in the future: %v", iatTime)
	}

	// Back-Channel Logout 1.0 §2.4 and §2.6 require exp, so a captured token cannot
	// be replayed later.
	if claims.ExpiresAt == 0 {
		return nil, fmt.Errorf("missing exp claim")
	}
	expTime := time.Unix(claims.ExpiresAt, 0)
	if time.Now().After(expTime.Add(5 * time.Minute)) {
		return nil, fmt.Errorf("logout token expired at %v", expTime)
	}

	if claims.Events == nil {
		return nil, fmt.Errorf("missing events claim")
	}
	if _, ok := claims.Events["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		return nil, fmt.Errorf("missing backchannel-logout event in events claim")
	}

	// Per spec.
	if claims.Nonce != "" {
		return nil, fmt.Errorf("nonce claim must not be present in logout token")
	}

	if claims.SessionID == "" && claims.Subject == "" {
		return nil, fmt.Errorf("logout token must contain either sid or sub claim")
	}

	// §2.5: reject a replayed jti, else a captured token could end a later login.
	if err := t.checkAndMarkLogoutJTIProcessed(claims.JTI, claims.IssuedAt); err != nil {
		return nil, err
	}

	return claims, nil
}

// checkAndMarkLogoutJTIProcessed records jti and rejects a second use (§2.5); it
// does nothing without a cache. Atomic SetIfAbsent covers all replicas; if the
// cache lacks it or it fails, a mutex-guarded Get then Set covers this process
// only.
func (t *TraefikOidc) checkAndMarkLogoutJTIProcessed(jti string, issuedAt int64) error {
	if jti == "" || t.sessionInvalidationCache == nil {
		return nil
	}
	keys := t.invalidationLookupKeys("jti", jti)
	key := keys[0]
	if len(keys) > 1 {
		if _, found := t.sessionInvalidationCache.Get(keys[1]); found {
			return fmt.Errorf("logout token replay: jti %s already processed", jti)
		}
	}

	if atomicCache, ok := t.sessionInvalidationCache.(AtomicSetIfAbsentCache); ok {
		claimed, err := atomicCache.SetIfAbsent(key, issuedAt, sessionInvalidationTTL)
		if err == nil {
			if !claimed {
				return fmt.Errorf("logout token replay: jti %s already processed", jti)
			}
			return nil
		}
		if err == backends.ErrSetNXAmbiguous {
			// The SET NX reply was lost, so this call may have written the key: a Get would
			// call a first use a replay. Accept; a real second delivery is caught later.
			return nil
		}
		// A cache error must not reject a valid token: fall through.
	}

	backchannelLogoutJTIMu.Lock()
	defer backchannelLogoutJTIMu.Unlock()

	if _, found := t.sessionInvalidationCache.Get(key); found {
		return fmt.Errorf("logout token replay: jti %s already processed", jti)
	}
	t.sessionInvalidationCache.Set(key, issuedAt, sessionInvalidationTTL)
	return nil
}

// validateLogoutTokenAudience reports whether aud contains clientID.
func (t *TraefikOidc) validateLogoutTokenAudience(aud interface{}) bool {
	// DCR rewrites clientID at runtime, so read it under metadataMu.
	t.metadataMu.RLock()
	clientID := t.clientID
	t.metadataMu.RUnlock()

	switch v := aud.(type) {
	case string:
		return v == clientID
	case []interface{}:
		for _, a := range v {
			if s, ok := a.(string); ok && s == clientID {
				return true
			}
		}
	case []string:
		for _, a := range v {
			if a == clientID {
				return true
			}
		}
	}
	return false
}

// verifyLogoutTokenSignature verifies with GetPublicKey, which refreshes the
// JWKS on an unknown kid, so a rotated key does not delay a logout.
func (t *TraefikOidc) verifyLogoutTokenSignature(jwt *JWT, tokenString string) error {
	t.logger.Debug("Verifying logout token signature")

	kid, ok := jwt.Header["kid"].(string)
	if !ok || kid == "" {
		return fmt.Errorf("missing key ID in token header")
	}

	alg, ok := jwt.Header["alg"].(string)
	if !ok || alg == "" {
		return fmt.Errorf("missing algorithm in token header")
	}

	t.metadataMu.RLock()
	jwksURL := t.jwksURL
	t.metadataMu.RUnlock()

	pubKey, err := t.jwkCache.GetPublicKey(context.Background(), jwksURL, kid, t.httpClient)
	if err != nil {
		return fmt.Errorf("failed to get public key for logout token: %w", err)
	}

	if err := verifySignatureWithKey(tokenString, pubKey, alg); err != nil {
		// The provider may rotate keys in place under the same kid: refetch JWKS once and
		// retry, else the logout is rejected until the JWKS cache expires.
		if freshKey, ferr := t.jwkCache.getPublicKeyFresh(context.Background(), jwksURL, kid, t.httpClient); ferr == nil {
			if verr := verifySignatureWithKey(tokenString, freshKey, alg); verr == nil {
				return nil
			}
		}
		return fmt.Errorf("signature verification failed: %w", err)
	}

	t.logger.Debug("Logout token signature verified successfully")
	return nil
}

// invalidateSession writes invalidation markers for sid and sub, when present.
func (t *TraefikOidc) invalidateSession(sid, sub string) error {
	if t.sessionInvalidationCache == nil {
		return fmt.Errorf("session invalidation cache not initialized")
	}

	now := time.Now().Unix()

	ttl := t.invalidationTTL()

	if sid != "" {
		key := t.buildSessionInvalidationKey("sid", sid)
		t.sessionInvalidationCache.Set(key, now, ttl)
		t.logger.Debugf("Invalidated session by sid: %s", sid)
	}

	// A sub marker ends all sessions of the user.
	if sub != "" {
		key := t.buildSessionInvalidationKey("sub", sub)
		t.sessionInvalidationCache.Set(key, now, ttl)
		t.logger.Debugf("Invalidated session by sub: %s", sub)
	}

	return nil
}

// invalidationTTL outlives the longest session: a marker that expires first
// lets an old cookie work again.
func (t *TraefikOidc) invalidationTTL() time.Duration {
	if t.sessionManager != nil && t.sessionManager.sessionMaxAge >= sessionInvalidationTTL {
		return t.sessionManager.sessionMaxAge + time.Hour
	}
	return sessionInvalidationTTL
}

// sessionInvalidationTime reads the marker timestamp: an int64 in memory, a
// float64 or json.Number from a JSON backend such as Redis.
func sessionInvalidationTime(val interface{}) (int64, bool) {
	switch v := val.(type) {
	case int64:
		return v, true
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// isSessionInvalidated reports whether a logout marker by sid or sub was written
// at or after sessionCreatedAt.
func (t *TraefikOidc) isSessionInvalidated(sid, sub string, sessionCreatedAt time.Time) bool {
	if t.sessionInvalidationCache == nil {
		return false
	}

	// Compare in whole seconds, as markers are.
	sessionCreatedAtSec := sessionCreatedAt.Truncate(time.Second)

	if sid != "" && t.invalidatedSince("sid", sid, sessionCreatedAtSec) {
		t.logger.Debugf("Session invalidated by sid: %s", sid)
		return true
	}

	if sub != "" && t.invalidatedSince("sub", sub, sessionCreatedAtSec) {
		t.logger.Debugf("Session invalidated by sub: %s", sub)
		return true
	}

	return false
}

// invalidatedSince reports whether a marker was written at or after createdAt.
func (t *TraefikOidc) invalidatedSince(keyType, value string, createdAt time.Time) bool {
	for _, key := range t.invalidationLookupKeys(keyType, value) {
		if val, found := t.sessionInvalidationCache.Get(key); found {
			if invalidatedAt, ok := sessionInvalidationTime(val); ok && !time.Unix(invalidatedAt, 0).Before(createdAt) {
				return true
			}
		}
	}
	return false
}

// buildSessionInvalidationKey builds the cache key of a marker.
func (t *TraefikOidc) buildSessionInvalidationKey(keyType, value string) string {
	// sub, sid and jti are unique only within an issuer; the cache is shared by
	// every instance, so scope the key to this instance's provider and client.
	// The audience is not part of the scope: a sibling route can use another one.
	if ns := t.tokenCache.Namespace(); ns != "" {
		// The client takes the audience position, so an instance with the
		// default audience has the same key as in earlier releases.
		scope := ns[:strings.LastIndexByte(ns, '|')]
		client := scope[strings.LastIndexByte(scope, '|')+1:]
		return fmt.Sprintf("session_invalidation:%s|%s|%s:%s", scope, client, keyType, value)
	}
	return fmt.Sprintf("session_invalidation:%s:%s", keyType, value)
}

// invalidationLookupKeys adds the audience-scoped key that earlier releases
// write.
func (t *TraefikOidc) invalidationLookupKeys(keyType, value string) []string {
	key := t.buildSessionInvalidationKey(keyType, value)
	if ns := t.tokenCache.Namespace(); ns != "" {
		if old := fmt.Sprintf("session_invalidation:%s|%s:%s", ns, keyType, value); old != key {
			return []string{key, old}
		}
	}
	return []string{key}
}

// sessionCreatedAtForInvalidation returns the login time to compare with IdP
// logout records. It prefers the session's created_at, which refresh keeps: a
// refreshed ID token has a new iat that postdates the logout. The iat is the
// fallback for a session without created_at.
func (t *TraefikOidc) sessionCreatedAtForInvalidation(idToken string, session *SessionData) time.Time {
	if ca := session.getCreatedAtUnsafe(); ca > 0 {
		return time.Unix(ca, 0)
	}
	if jwt, err := parseJWT(idToken); err == nil {
		if iat, ok := jwt.Claims["iat"].(float64); ok {
			return time.Unix(int64(iat), 0)
		}
	}
	return time.Time{} // zero: treated as invalidated -> safe re-auth
}

// invalidationInputs returns sid, sub and login time for the IdP-logout check.
func (t *TraefikOidc) invalidationInputs(idToken string, session *SessionData) (sid, sub string, createdAt time.Time) {
	createdAt = t.sessionCreatedAtForInvalidation(idToken, session)
	jwt, err := parseJWT(idToken)
	if err != nil {
		return "", "", createdAt
	}
	sid, _ = jwt.Claims["sid"].(string)
	sub, _ = jwt.Claims["sub"].(string)
	return sid, sub, createdAt
}

// loggedOutByIdP reports whether back-channel or front-channel logout covers
// the session.
func (t *TraefikOidc) loggedOutByIdP(session *SessionData) bool {
	if !t.enableBackchannelLogout && !t.enableFrontchannelLogout {
		return false
	}
	idToken := session.GetIDToken()
	if idToken == "" {
		return false
	}
	sid, sub, createdAt := t.invalidationInputs(idToken, session)
	return t.isSessionInvalidated(sid, sub, createdAt)
}

// extractSessionInfo returns sid, sub and iat (now if absent) of an ID token.
func (t *TraefikOidc) extractSessionInfo(idToken string) (sid, sub string, createdAt time.Time) {
	if idToken == "" {
		return "", "", time.Time{}
	}

	jwt, err := parseJWT(idToken)
	if err != nil {
		return "", "", time.Time{}
	}

	if sidVal, ok := jwt.Claims["sid"].(string); ok {
		sid = sidVal
	}

	if subVal, ok := jwt.Claims["sub"].(string); ok {
		sub = subVal
	}

	if iatVal, ok := jwt.Claims["iat"].(float64); ok {
		createdAt = time.Unix(int64(iatVal), 0)
	} else {
		createdAt = time.Now()
	}

	return sid, sub, createdAt
}

// determineLogoutPath returns "backchannel", "frontchannel", "rp" or "".
func (t *TraefikOidc) determineLogoutPath(path string) string {
	if t.backchannelLogoutPath != "" && path == t.backchannelLogoutPath {
		return "backchannel"
	}

	if t.frontchannelLogoutPath != "" && path == t.frontchannelLogoutPath {
		return "frontchannel"
	}

	if path == t.logoutURLPath {
		return "rp"
	}

	return ""
}

// normalizeLogoutPath makes a path start with / and host-relative.
func normalizeLogoutPath(path string) string {
	if path == "" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// A second / or \ would make browsers treat the path as another host.
	if len(path) > 1 && (path[1] == '/' || path[1] == '\\') {
		path = strings.TrimLeft(path, "/\\")
		if path != "" {
			path = "/" + path
		}
	}
	return path
}
