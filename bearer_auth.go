// Package traefikoidc: the bearer-token (M2M) authentication path.
//
// Off unless Config.EnableBearerAuth is set. A request with "Authorization:
// Bearer <token>" is verified against the provider and forwarded without a cookie
// session.
//
// Rules:
//   - Access tokens only; detectTokenType rejects ID tokens.
//   - An explicit audience or resource is mandatory (New checks at startup).
//   - alg and kid are pinned before any JWKS fetch, to deny amplification.
//   - An iat age cap bounds forever-tokens and clock abuse.
//   - Multi-audience tokens need a matching azp.
//   - Repeated 401s per source IP get 429 with Retry-After.
//   - No path records access-token JTIs for replay. The blacklist that
//     RevokeToken fills (raw token and jti) is checked before acceptance.
//   - The identifier comes from BearerIdentifierClaim (default "sub"), never
//     from UserIdentifierClaim, to avoid unverified-email spoofing.
//   - The identifier is sanitized (length, control, bidi and delimiter chars).
//   - Excluded URLs forward without the Authorization header.
//
// Threat model: docs/BEARER_AUTH.md.
package traefikoidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
)

const bearerPrefix = "Bearer "

// bearerAlgAllowlist holds the accepted JWS algorithms: asymmetric only, so no
// HS* key confusion and no "none". It matches jwt.Verify but runs before the
// JWKS fetch, so attacker noise cannot amplify.
var bearerAlgAllowlist = map[string]struct{}{
	"RS256": {}, "RS384": {}, "RS512": {},
	"PS256": {}, "PS384": {}, "PS512": {},
	"ES256": {}, "ES384": {}, "ES512": {},
}

// bearerKidMaxLen bounds memory and cache keys against attacker-chosen kid values.
const bearerKidMaxLen = 256

// validKidChar allows only letters, digits and . _ - = in a kid.
func validKidChar(r rune) bool {
	if r >= 'a' && r <= 'z' {
		return true
	}
	if r >= 'A' && r <= 'Z' {
		return true
	}
	if r >= '0' && r <= '9' {
		return true
	}
	switch r {
	case '.', '_', '-', '=':
		return true
	}
	return false
}

// bearerErrorKind categorizes a failure; writeBearerError maps it to the response.
type bearerErrorKind int

const (
	bearerErrInvalidRequest bearerErrorKind = iota
	bearerErrInvalidToken
	bearerErrTokenInactive
	bearerErrInvalidIdentifier
	bearerErrForbidden
	bearerErrThrottled
	bearerErrIntrospectionUnavailable
)

type bearerError struct {
	kind   bearerErrorKind
	reason string
	// retryAfter is the remaining penalty, when known.
	retryAfter time.Duration
}

func (e *bearerError) Error() string { return e.reason }

func newBearerError(kind bearerErrorKind, reason string) *bearerError {
	return &bearerError{kind: kind, reason: reason}
}

// joseHeader is the part of the JWS header read before full verification, so alg
// and kid are pinned without decoding the claims.
type joseHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// joseHeaderWellFormed reports whether token is structurally a JWT (three
// segments, JSON header). It applies no alg/kid policy, so routing between JWT
// and opaque depends on structure only: a JWT with a bad alg stays on the JWT
// path and fails there.
func joseHeaderWellFormed(token string) bool {
	dot := strings.IndexByte(token, '.')
	if dot <= 0 {
		return false
	}
	if strings.Count(token[dot+1:], ".") != 1 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(token[:dot])
		if err != nil {
			return false
		}
	}
	var hdr joseHeader
	return json.Unmarshal(raw, &hdr) == nil
}

// parseBearerJOSEHeader pins alg and kid from the first segment. It does not
// check payload or signature.
func parseBearerJOSEHeader(token string) *bearerError {
	dot := strings.IndexByte(token, '.')
	if dot <= 0 {
		return newBearerError(bearerErrInvalidToken, "malformed JWT: no header segment")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		// Some IdPs pad with '=': retry with URLEncoding.
		raw, err = base64.URLEncoding.DecodeString(token[:dot])
		if err != nil {
			return newBearerError(bearerErrInvalidToken, "malformed JWT: header not base64url")
		}
	}
	var hdr joseHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return newBearerError(bearerErrInvalidToken, "malformed JWT: header not JSON")
	}
	if _, ok := bearerAlgAllowlist[hdr.Alg]; !ok {
		return newBearerError(bearerErrInvalidToken, fmt.Sprintf("disallowed alg %q on bearer path", hdr.Alg))
	}
	if hdr.Kid == "" {
		return newBearerError(bearerErrInvalidToken, "missing kid header")
	}
	if len(hdr.Kid) > bearerKidMaxLen {
		return newBearerError(bearerErrInvalidToken, "kid header exceeds max length")
	}
	for _, r := range hdr.Kid {
		if !validKidChar(r) {
			return newBearerError(bearerErrInvalidToken, "kid header contains disallowed characters")
		}
	}
	return nil
}

// headerClaimRuneReason says why r is unsafe in a claim-derived header value, or
// "". It adds to headerInjectionRuneReason the delimiters , ; = and " { }, which
// would inject entries into comma-joined lists or break naive parsers downstream.
func headerClaimRuneReason(r rune) string {
	if reason := headerInjectionRuneReason(r); reason != "" {
		return reason
	}
	// These are unsafe only in delimited or list values (joined headers,
	// identifiers), not in free-form headers; see headerValueReason.
	if r == ',' || r == ';' || r == '=' || r == '"' || r == '{' || r == '}' {
		return "delimiter or bracketing character"
	}
	return ""
}

// headerInjectionRuneReason says why r is unsafe in any HTTP header value, or
// "": control characters (CR/LF injection) and bidi overrides (RTL spoofing). It
// allows , ; = which free-form values such as bearer tokens need.
func headerInjectionRuneReason(r rune) string {
	if unicode.IsControl(r) {
		return "control character"
	}
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
		return "bidi-override character"
	}
	return ""
}

// headerReasonTooLong is the headerValueReason result for an over-long value.
const headerReasonTooLong = "exceeds max length"

// headerValueReason says why value cannot be forwarded as a free-form header
// value, or "": longer than maxLen (<=0 disables), or a control or bidi rune.
// Empty is allowed. The reason never includes the value, so it is safe to log.
func headerValueReason(value string, maxLen int) string {
	if maxLen > 0 && len(value) > maxLen {
		return headerReasonTooLong
	}
	for _, r := range value {
		if reason := headerInjectionRuneReason(r); reason != "" {
			return reason
		}
	}
	return ""
}

// headerClaimValueReason is headerValueReason for claim-derived values: it also
// rejects empty values and the delimiters of headerClaimRuneReason. The reason is
// safe to log.
func headerClaimValueReason(value string, maxLen int) string {
	if value == "" {
		return "empty value"
	}
	if maxLen > 0 && len(value) > maxLen {
		return "exceeds max length"
	}
	for _, r := range value {
		if reason := headerClaimRuneReason(r); reason != "" {
			return reason
		}
	}
	return ""
}

// sanitizeHeaderClaimValue trims raw and fails closed if headerClaimValueReason
// rejects it. The cookie path uses it for the identifier and the values joined
// into X-User-Groups and X-User-Roles.
func sanitizeHeaderClaimValue(raw string, maxLen int) (string, bool) {
	value := strings.TrimSpace(raw)
	if headerClaimValueReason(value, maxLen) != "" {
		return "", false
	}
	return value, true
}

// sanitizeBearerIdentifier trims and validates the principal identifier before
// it goes into headers. net/http rejects CRLF, but not bidi or delimiter runes.
func sanitizeBearerIdentifier(raw string, maxLen int) (string, *bearerError) {
	identifier := strings.TrimSpace(raw)
	if identifier == "" {
		return "", newBearerError(bearerErrInvalidIdentifier, "identifier claim empty")
	}
	if maxLen > 0 && len(identifier) > maxLen {
		return "", newBearerError(bearerErrInvalidIdentifier, "identifier exceeds max length")
	}
	for _, r := range identifier {
		if reason := headerClaimRuneReason(r); reason != "" {
			return "", newBearerError(bearerErrInvalidIdentifier, "identifier contains "+reason)
		}
	}
	return identifier, nil
}

// resolveBearerIdentifier reads claimName (default "sub"), independent of the
// cookie path's userIdentifierClaim to avoid unverified-email spoofing.
func resolveBearerIdentifier(claims map[string]interface{}, claimName string) (string, *bearerError) {
	if claimName == "" {
		claimName = "sub"
	}
	raw, ok := claims[claimName]
	if !ok {
		return "", newBearerError(bearerErrInvalidIdentifier, fmt.Sprintf("missing claim %q", claimName))
	}
	// A numeric claim is stringified, not rejected.
	if s, isScalar := claimScalarString(raw); isScalar {
		return s, nil
	}
	return "", newBearerError(bearerErrInvalidIdentifier, fmt.Sprintf("claim %q is not a scalar string or number", claimName))
}

// enforceMultiAudienceAzp requires azp == clientID when aud has several entries.
func enforceMultiAudienceAzp(claims map[string]interface{}, clientID string) *bearerError {
	audRaw, ok := claims["aud"]
	if !ok {
		return nil // verifyToken already rejects missing aud
	}
	arr, ok := audRaw.([]interface{})
	if !ok {
		return nil // single-string aud
	}
	if len(arr) <= 1 {
		return nil
	}
	azpRaw, ok := claims["azp"]
	if !ok {
		return newBearerError(bearerErrInvalidToken, "multi-audience token missing azp")
	}
	azp, ok := azpRaw.(string)
	if !ok || azp == "" {
		return newBearerError(bearerErrInvalidToken, "multi-audience token has empty/non-string azp")
	}
	if azp != clientID {
		return newBearerError(bearerErrInvalidToken, "multi-audience token azp does not match clientID")
	}
	return nil
}

// enforceIatAge rejects a token whose iat is older than maxAge, is missing, or
// lies beyond the future skew tolerance. maxAge <= 0 disables.
func enforceIatAge(claims map[string]interface{}, maxAge time.Duration) *bearerError {
	if maxAge <= 0 {
		return nil
	}
	iatRaw, ok := claims["iat"].(float64)
	if !ok {
		// iat is optional in RFC 7519, but without it the age is unbounded: fail closed.
		// New() always sets maxTokenAge > 0 (unset or 0 means 24h).
		return newBearerError(bearerErrInvalidToken, "missing iat claim")
	}
	iat := time.Unix(int64(iatRaw), 0)
	if time.Since(iat) > maxAge {
		return newBearerError(bearerErrInvalidToken, "token iat outside age bound")
	}
	// Opaque tokens skip jwt.Verify: a future iat would defeat the age bound.
	if time.Until(iat) > ClockSkewToleranceFuture {
		return newBearerError(bearerErrInvalidToken, "token iat in the future")
	}
	return nil
}

// hashIdentifierForLog returns a short SHA-256 prefix, so info logs can trace a
// rejected principal without PII.
func hashIdentifierForLog(identifier string) string {
	if identifier == "" {
		return "(none)"
	}
	sum := sha256.Sum256([]byte(identifier))
	return hex.EncodeToString(sum[:4]) // 8 hex chars
}

// --- Per-IP failure throttle ---

// bearerFailureTracker counts bearer 401s per source IP and puts repeat
// offenders in a 429 penalty box, to bound guessing and CPU/JWKS load.
type bearerFailureTracker struct {
	mu      sync.Mutex
	entries map[string]*bearerFailureEntry
	// Copied at construction, so a reconfigure does not race with requests.
	threshold int
	window    time.Duration
	penalty   time.Duration
	// nextSweepAt is the map size that triggers the next sweep. It doubles after
	// each sweep: a fixed gate re-scans on every failure during a distinct-IP
	// flood, O(n^2) under mu, which blocked() also needs.
	nextSweepAt int
	// sweepPasses counts full-map sweeps; tests read it.
	sweepPasses int
}

type bearerFailureEntry struct {
	firstFailureAt time.Time
	penaltyUntil   time.Time
	wake           chan struct{} // closed when a verification slot frees
	count          int
	inflight       int
}

// defaultBearerEntrySweepThreshold is the smallest map size that is swept.
const defaultBearerEntrySweepThreshold = 1024

func newBearerFailureTracker(threshold int, window, penalty time.Duration) *bearerFailureTracker {
	if threshold <= 0 {
		threshold = 20
	}
	if window <= 0 {
		window = 60 * time.Second
	}
	if penalty <= 0 {
		penalty = 60 * time.Second
	}
	return &bearerFailureTracker{
		entries:     make(map[string]*bearerFailureEntry),
		threshold:   threshold,
		window:      window,
		penalty:     penalty,
		nextSweepAt: defaultBearerEntrySweepThreshold,
	}
}

// blocked reports whether ip is in the penalty box and for how much longer.
func (b *bearerFailureTracker) blocked(ip string) (bool, time.Duration) {
	if b == nil || ip == "" {
		return false, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[ip]
	if !ok {
		return false, 0
	}
	now := time.Now()
	if !e.penaltyUntil.IsZero() && now.Before(e.penaltyUntil) {
		return true, time.Until(e.penaltyUntil)
	}
	return false, 0
}

// acquire reserves a verification slot for ip. It waits while the in-flight
// verifications could fill the penalty box, so a burst cannot outrun the count.
// Each true needs one release.
func (b *bearerFailureTracker) acquire(ctx context.Context, ip string) (bool, time.Duration) {
	if b == nil || ip == "" {
		return true, 0
	}
	for {
		b.mu.Lock()
		now := time.Now()
		e, ok := b.entries[ip]
		if !ok {
			b.sweepLocked(now)
			e = &bearerFailureEntry{firstFailureAt: now}
			b.entries[ip] = e
		}
		if now.Before(e.penaltyUntil) {
			retryAfter := e.penaltyUntil.Sub(now)
			b.mu.Unlock()
			return false, retryAfter
		}
		failures := e.count
		if now.Sub(e.firstFailureAt) > b.window {
			failures = 0
		}
		if e.inflight == 0 || failures+e.inflight < b.threshold {
			e.inflight++
			b.mu.Unlock()
			return true, 0
		}
		if e.wake == nil {
			e.wake = make(chan struct{})
		}
		wake := e.wake
		b.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return false, 0
		}
	}
}

// release frees a slot taken by acquire.
func (b *bearerFailureTracker) release(ip string) {
	if b == nil || ip == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[ip]
	if !ok {
		return
	}
	e.inflight--
	if e.wake != nil {
		close(e.wake)
		e.wake = nil
	}
	if e.inflight == 0 && e.count == 0 && e.penaltyUntil.IsZero() {
		delete(b.entries, ip)
	}
}

// recordFailure counts a failure and starts the penalty at threshold within window.
func (b *bearerFailureTracker) recordFailure(ip string) {
	if b == nil || ip == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.sweepLocked(now)
	e, ok := b.entries[ip]
	if !ok {
		e = &bearerFailureEntry{firstFailureAt: now}
		b.entries[ip] = e
	} else if now.Sub(e.firstFailureAt) > b.window {
		e.firstFailureAt, e.penaltyUntil, e.count = now, time.Time{}, 0
	}
	e.count++
	if e.count >= b.threshold {
		e.penaltyUntil = now.Add(b.penalty)
	}
}

// sweepLocked bounds the map. Caller holds b.mu.
func (b *bearerFailureTracker) sweepLocked(now time.Time) {
	// Drop only entries that are idle, have no penalty still recent and are outside
	// the window: an untripped counter has a zero penaltyUntil, so that test alone
	// would erase it and it could never trip.
	// The sweep is gated on nextSweepAt (see its field comment).
	if len(b.entries) > b.nextSweepAt {
		cutoff := now.Add(-(b.window + b.penalty))
		for k, e := range b.entries {
			if e.inflight == 0 && e.penaltyUntil.Before(cutoff) && now.Sub(e.firstFailureAt) > b.window {
				delete(b.entries, k)
			}
		}
		b.sweepPasses++
		next := 2 * len(b.entries)
		if next < defaultBearerEntrySweepThreshold {
			next = defaultBearerEntrySweepThreshold
		}
		b.nextSweepAt = next
	}
}

// recordSuccess resets the failure counter of ip. An active penalty stays.
func (b *bearerFailureTracker) recordSuccess(ip string) {
	if b == nil || ip == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[ip]
	if !ok {
		return
	}
	now := time.Now()
	if e.penaltyUntil.IsZero() || now.After(e.penaltyUntil) {
		e.count = 0
		e.firstFailureAt = now
	}
}

// clientIPForBearer keys the failure tracker on RemoteAddr only:
// X-Forwarded-For is attacker-controlled. Behind a shared proxy the throttle
// still caps churn; for per-client limits set TrustedProxies.
func clientIPForBearer(req *http.Request) string {
	if req == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	// One IPv6 /64 shares a key, so a single host cannot mint 2^64 entries.
	return limiterKey(host)
}

// bearerSourceKey returns the failure-tracker key. Without TrustedProxies it
// is clientIPForBearer; with them it is the resolved client's bucket.
func (t *TraefikOidc) bearerSourceKey(req *http.Request) string {
	if t.trustedProxies == nil {
		return clientIPForBearer(req)
	}
	ip, _ := resolveClientSource(req, t.trustedProxies)
	return limiterKey(ip)
}

// --- Bearer auth entrypoint ---

// detectBearerToken returns the token of an Authorization: Bearer header
// (scheme case-insensitive).
func detectBearerToken(req *http.Request) (string, bool) {
	if req == nil {
		return "", false
	}
	h := req.Header.Get("Authorization")
	if len(h) < len(bearerPrefix) {
		return "", false
	}
	if !strings.EqualFold(h[:len(bearerPrefix)], bearerPrefix) {
		return "", false
	}
	token := strings.TrimSpace(h[len(bearerPrefix):])
	if token == "" {
		return "", false
	}
	return token, true
}

// hasSessionCookie reports whether any cookie has the session prefix; it drives
// the cookie-over-bearer precedence.
func (t *TraefikOidc) hasSessionCookie(req *http.Request) bool {
	if t.sessionManager == nil {
		return false
	}
	prefix := t.sessionManager.GetCookiePrefix()
	if prefix == "" {
		return false
	}
	for _, c := range req.Cookies() {
		if strings.HasPrefix(c.Name, prefix) {
			return true
		}
	}
	return false
}

// writeBearerError writes the 401, 403, 429 or 503 response. The body is generic
// and the reason is logged at debug only. WWW-Authenticate is configurable.
func (t *TraefikOidc) writeBearerError(rw http.ResponseWriter, req *http.Request, err *bearerError) {
	var (
		status     int
		errCode    string
		body       string
		retryAfter time.Duration
	)
	switch err.kind {
	case bearerErrInvalidRequest:
		status = http.StatusUnauthorized
		errCode = "invalid_request"
		body = "Unauthorized"
	case bearerErrInvalidToken, bearerErrTokenInactive, bearerErrInvalidIdentifier:
		status = http.StatusUnauthorized
		errCode = "invalid_token"
		body = "Unauthorized"
	case bearerErrForbidden:
		status = http.StatusForbidden
		body = "Access denied"
	case bearerErrThrottled:
		status = http.StatusTooManyRequests
		body = "Too Many Requests"
		retryAfter = err.retryAfter
		if retryAfter <= 0 {
			retryAfter = t.bearerFailurePenalty
		}
	case bearerErrIntrospectionUnavailable:
		status = http.StatusServiceUnavailable
		body = "Service Unavailable"
	default:
		status = http.StatusUnauthorized
		body = "Unauthorized"
	}

	if t.bearerEmitWWWAuthenticate && errCode != "" {
		rw.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error=%q`, errCode))
	}
	if retryAfter > 0 {
		rw.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())))
	}
	// A cached 401 or 429 could replay after the penalty or session changes.
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.WriteHeader(status)
	_, _ = rw.Write([]byte(body)) // Safe to ignore: best-effort error body write

	if t.logger != nil {
		t.logger.Debugf("bearer auth rejected: status=%d category=%v reason=%q path=%s",
			status, err.kind, err.reason, req.URL.Path)
	}
}

// bearerHasCachedVerdict reports whether the request's bearer token already
// holds a positive verification verdict. It only gates entry to the normal
// flow: blacklist, expiry, audience and logout checks still run there.
func (t *TraefikOidc) bearerHasCachedVerdict(req *http.Request) bool {
	if t.tokenCache == nil {
		return false
	}
	token, ok := detectBearerToken(req)
	if !ok || len(token) > AccessTokenConfig.MaxLength {
		return false
	}
	claims, hit := t.tokenCache.Get(token)
	return hit && len(claims) > 0
}

// bearerRecordFailure counts a failure unless the request was admitted past
// the penalty box, where a failure must not extend the penalty.
func (t *TraefikOidc) bearerRecordFailure(ip string, admitted bool) {
	if !admitted {
		t.bearerFailureTracker.recordFailure(ip)
	}
}

func (t *TraefikOidc) bearerRecordSuccess(ip string, admitted bool) {
	if !admitted {
		t.bearerFailureTracker.recordSuccess(ip)
	}
}

// handleBearerRequest authenticates a bearer request. ServeHTTP calls it when
// bearer auth applies and takes precedence over cookies.
func (t *TraefikOidc) handleBearerRequest(rw http.ResponseWriter, req *http.Request) {
	ip := t.bearerSourceKey(req)

	// A boxed source passes only with a token that has a cached positive verdict:
	// forged tokens from a shared address (NAT, LB, IPv6 /64) cannot lock out its
	// legitimate clients, and unknown tokens skip verification.
	admitted := false
	cached := t.bearerHasCachedVerdict(req)
	if blocked, retryAfter := t.bearerFailureTracker.blocked(ip); blocked {
		if !cached {
			// Report the remaining penalty, not the configured duration.
			throttled := newBearerError(bearerErrThrottled, "ip in penalty box")
			throttled.retryAfter = retryAfter
			t.writeBearerError(rw, req, throttled)
			return
		}
		admitted = true
	}

	p, bErr := t.authenticateBearer(req, ip, cached, admitted)
	if bErr != nil {
		t.writeBearerError(rw, req, bErr)
		return
	}
	if t.logger != nil {
		t.logger.Debugf("bearer auth success: identifier_hash=%s path=%s",
			hashIdentifierForLog(p.Identifier), req.URL.Path)
	}
	t.forwardAuthorized(rw, req, p)
}

// authenticateBearer verifies the request's bearer token and counts the
// outcome against its source. A token without a cached verdict holds a slot of
// that source until the outcome is counted.
func (t *TraefikOidc) authenticateBearer(req *http.Request, ip string, cached, admitted bool) (*principal, *bearerError) {
	if !cached && !admitted {
		ok, retryAfter := t.bearerFailureTracker.acquire(req.Context(), ip)
		if !ok {
			throttled := newBearerError(bearerErrThrottled, "ip in penalty box")
			throttled.retryAfter = retryAfter
			return nil, throttled
		}
		defer t.bearerFailureTracker.release(ip)
	}

	token, ok := detectBearerToken(req)
	if !ok {
		t.bearerRecordFailure(ip, admitted)
		return nil, newBearerError(bearerErrInvalidRequest, "missing or empty bearer token")
	}
	if len(token) > AccessTokenConfig.MaxLength {
		t.bearerRecordFailure(ip, admitted)
		return nil, newBearerError(bearerErrInvalidToken, "token exceeds max length")
	}

	var p *principal
	var bErr *bearerError
	switch {
	case joseHeaderWellFormed(token):
		if bErr = parseBearerJOSEHeader(token); bErr != nil {
			t.bearerRecordFailure(ip, admitted)
			return nil, bErr
		}
		p, bErr = t.buildPrincipalFromBearerToken(token)
	case t.requireTokenIntrospection:
		p, bErr = t.buildPrincipalFromOpaqueIntrospection(token)
	default:
		bErr = newBearerError(bearerErrInvalidToken, "token is not a valid JWT")
	}
	if bErr != nil {
		if bErr.kind != bearerErrIntrospectionUnavailable {
			t.bearerRecordFailure(ip, admitted)
		}
		return nil, bErr
	}

	t.bearerRecordSuccess(ip, admitted)
	return p, nil
}

func (t *TraefikOidc) buildPrincipalFromBearerToken(token string) (*principal, *bearerError) {
	if err := t.verifyTokenWithOpts(token); err != nil {
		return nil, newBearerError(bearerErrInvalidToken, "token verification failed: "+err.Error())
	}

	parsed, err := parseJWT(token)
	if err != nil {
		return nil, newBearerError(bearerErrInvalidToken, "post-verify parseJWT failed: "+err.Error())
	}
	claims := parsed.Claims

	// detectTokenType checks nonce, typ, token_use, scope and aud.
	if t.detectTokenType(parsed, token) {
		return nil, newBearerError(bearerErrInvalidToken, "ID tokens are not accepted on the bearer path")
	}
	// Explicit checks cover cases the heuristic misses.
	if nonce, ok := claims["nonce"].(string); ok && nonce != "" {
		return nil, newBearerError(bearerErrInvalidToken, "nonce claim present (ID-token shape)")
	}
	if tu, ok := claims["token_use"].(string); ok && tu == "id" {
		return nil, newBearerError(bearerErrInvalidToken, "token_use=id rejected")
	}

	// clientCredentials snapshots clientID because DCR rewrites it at runtime.
	clientID, _, _, _, _ := t.clientCredentials()
	if bErr := enforceMultiAudienceAzp(claims, clientID); bErr != nil {
		return nil, bErr
	}
	if bErr := enforceIatAge(claims, t.maxTokenAge); bErr != nil {
		return nil, bErr
	}

	if t.requireTokenIntrospection {
		if bErr := t.introspectOnBearerPath(token); bErr != nil {
			return nil, bErr
		}
	}

	// Reject tokens of a logged-out session, as the cookie path does, with iat as
	// the creation time. An iat-less token gets the zero time, so it counts as
	// issued before any logout (fail closed); enforceIatAge normally rejects it
	// first.
	subjectForInvalidation, _ := claims["sub"].(string)
	sidForInvalidation, _ := claims["sid"].(string)
	var createdAt time.Time
	if iat, ok := claims["iat"].(float64); ok {
		createdAt = time.Unix(int64(iat), 0)
	}
	if floor := t.userRevocationFloor("sub", subjectForInvalidation); floor > 0 && createdAt.Unix() <= floor {
		return nil, newBearerError(bearerErrInvalidToken, "token predates a revocation without its own record")
	}
	if t.isSessionInvalidated(sidForInvalidation, subjectForInvalidation, createdAt) {
		return nil, newBearerError(bearerErrInvalidToken, "session has been invalidated (logout)")
	}

	rawIdentifier, bErr := resolveBearerIdentifier(claims, t.bearerIdentifierClaim)
	if bErr != nil {
		return nil, bErr
	}
	identifier, bErr := sanitizeBearerIdentifier(rawIdentifier, t.maxIdentifierLength)
	if bErr != nil {
		return nil, bErr
	}

	subject, _ := claims["sub"].(string)
	clientID, _ = claims["azp"].(string)
	if clientID == "" {
		clientID, _ = claims["client_id"].(string)
	}

	return &principal{
		Source:      sourceBearer,
		Identifier:  identifier,
		Subject:     subject,
		ClientID:    clientID,
		Claims:      claims,
		AccessToken: token,
	}, nil
}

// buildPrincipalFromOpaqueIntrospection authenticates a non-JWT bearer token by
// RFC 7662 introspection (requireTokenIntrospection only). An opaque token has no
// local verification, so this applies every gate of the JWT path: allowOpaqueTokens,
// revocation blacklist, token type, expiry, nbf, client binding, maxTokenAge,
// logout invalidation and identifier sanitizing.
func (t *TraefikOidc) buildPrincipalFromOpaqueIntrospection(token string) (*principal, *bearerError) {
	if !t.allowOpaqueTokens {
		return nil, newBearerError(bearerErrInvalidToken, "opaque tokens are not enabled (set allowOpaqueTokens to true)")
	}

	// Check local revocation first, as verifyTokenWithOpts does: logout calls
	// RevokeToken, and provider-side revocation is best-effort and often unset.
	if t.isTokenBlacklisted(token) {
		return nil, newBearerError(bearerErrTokenInactive, "token has been revoked")
	}

	resp, err := t.introspectToken(token)
	if err != nil {
		// Any transport or HTTP error, also a 4xx (RFC 7662 s2.3: our own credentials
		// were rejected), is an outage, not a verdict. Only 200 with active=false is one.
		return nil, newBearerError(bearerErrIntrospectionUnavailable, "introspection failed: "+err.Error())
	}
	if !resp.Active {
		return nil, newBearerError(bearerErrTokenInactive, "introspection reports token inactive")
	}
	// Accept the access-token spellings, as introspectOnBearerPath does.
	if resp.TokenType != "" && resp.TokenType != "access_token" && resp.TokenType != "Bearer" {
		return nil, newBearerError(bearerErrTokenInactive, "introspection token_type is not a bearer access token")
	}
	if resp.otherTokenKind() {
		return nil, newBearerError(bearerErrTokenInactive, "introspection token_use or typ is not an access token")
	}
	if resp.Exp > 0 && time.Now().After(time.Unix(resp.Exp, 0)) {
		return nil, newBearerError(bearerErrTokenInactive, "introspection reports token expired")
	}
	// No clock-skew tolerance, like validateOpaqueToken. The JWT path allows
	// ClockSkewTolerancePast.
	if resp.Nbf > 0 && time.Now().Before(time.Unix(resp.Nbf, 0)) {
		return nil, newBearerError(bearerErrTokenInactive, "introspection reports token not yet valid (nbf)")
	}
	// A revoked jti also rejects an opaque token that echoes it, as on the JWT path.
	// Like there, disableReplayDetection turns the jti check off.
	if floor := t.userRevocationFloor("sub", resp.Sub); floor > 0 && resp.Iat <= floor {
		return nil, newBearerError(bearerErrTokenInactive, "token predates a revocation without its own record")
	}
	if resp.Jti != "" && !t.disableReplayDetection && t.isJTIBlacklisted(resp.Jti) {
		return nil, newBearerError(bearerErrTokenInactive, "token replay detected (jti blacklisted)")
	}
	clientID, _, _, audience, _ := t.clientCredentials()
	if audience != "" && audience != clientID {
		// A distinct API audience is configured: the response must carry it.
		if resp.Aud == nil || verifyAudience(resp.Aud, audience) != nil {
			return nil, newBearerError(bearerErrTokenInactive, "introspection audience mismatch")
		}
	} else {
		// audience == clientID: RFC 7662 leaves client scoping to the server, so bind
		// the token to this client by client_id or aud; else another client's token
		// would pass.
		clientBound := resp.ClientID == clientID ||
			(resp.Aud != nil && verifyAudience(resp.Aud, clientID) == nil)
		if !clientBound {
			return nil, newBearerError(bearerErrTokenInactive, "introspection client_id/audience does not match this client")
		}
	}

	// RFC 7662 iat is optional, but maxTokenAge is always set, so a response
	// without iat fails closed.
	iatClaims := map[string]interface{}{}
	if resp.Iat > 0 {
		iatClaims["iat"] = float64(resp.Iat)
	}
	if bErr := enforceIatAge(iatClaims, t.maxTokenAge); bErr != nil {
		return nil, bErr
	}

	// Reject logged-out sessions, by sid too: front-channel and sid-only
	// backchannel logouts record sid only. No iat means zero time (fail closed).
	var createdAt time.Time
	if resp.Iat > 0 {
		createdAt = time.Unix(resp.Iat, 0)
	}
	if t.isSessionInvalidated(resp.Sid, resp.Sub, createdAt) {
		return nil, newBearerError(bearerErrInvalidToken, "session has been invalidated (logout)")
	}

	// Copy every response member, so bearerIdentifierClaim can name any of them.
	claims := map[string]interface{}{}
	if resp.Sub != "" {
		claims["sub"] = resp.Sub
	}
	if resp.Username != "" {
		claims["username"] = resp.Username
	}
	if resp.ClientID != "" {
		claims["client_id"] = resp.ClientID
	}
	if resp.Scope != "" {
		claims["scope"] = resp.Scope
	}
	if resp.Iss != "" {
		claims["iss"] = resp.Iss
	}
	if resp.Jti != "" {
		claims["jti"] = resp.Jti
	}
	if resp.Aud != nil {
		claims["aud"] = resp.Aud
	}
	rawIdentifier, bErr := resolveBearerIdentifier(claims, t.bearerIdentifierClaim)
	if bErr != nil {
		return nil, bErr
	}
	identifier, bErr := sanitizeBearerIdentifier(rawIdentifier, t.maxIdentifierLength)
	if bErr != nil {
		return nil, bErr
	}
	return &principal{
		Claims:      claims,
		Identifier:  identifier,
		Subject:     resp.Sub,
		AccessToken: token,
		Source:      sourceBearer,
	}, nil
}

// introspectOnBearerPath checks real-time revocation: 401 for a rejected token,
// 503 when the endpoint fails.
func (t *TraefikOidc) introspectOnBearerPath(token string) *bearerError {
	resp, err := t.introspectToken(token)
	if err != nil {
		// Errors are an outage, not a verdict: 401/403 means our credentials were
		// rejected, 408/429 throttling. Only 200 with active=false rejects the token.
		return newBearerError(bearerErrIntrospectionUnavailable, "introspection failed: "+err.Error())
	}
	if !resp.Active {
		return newBearerError(bearerErrTokenInactive, "introspection reports token inactive")
	}
	// Reject a definite non-access token_type such as refresh_token; providers may
	// omit it. RFC 6749 spells the access type "Bearer".
	if resp.TokenType != "" && resp.TokenType != "access_token" && resp.TokenType != "Bearer" {
		return newBearerError(bearerErrTokenInactive, "introspection token_type is not a bearer access token")
	}
	if resp.otherTokenKind() {
		return newBearerError(bearerErrTokenInactive, "introspection token_use or typ is not an access token")
	}
	// An active response past exp must fail, as on the session path.
	if resp.Exp > 0 {
		expTime := time.Unix(resp.Exp, 0)
		if time.Now().After(expTime) {
			return newBearerError(bearerErrTokenInactive, "introspection reports token expired")
		}
	}
	// A distinct API audience must be present and match, as on the session path, so
	// a token for another audience cannot pass. aud is a string or an array.
	clientID, _, _, audience, _ := t.clientCredentials()
	if audience != "" && audience != clientID {
		if resp.Aud == nil {
			return newBearerError(bearerErrTokenInactive, "introspection reports no audience")
		}
		if err := verifyAudience(resp.Aud, audience); err != nil {
			return newBearerError(bearerErrTokenInactive, "introspection audience mismatch")
		}
	}
	return nil
}
