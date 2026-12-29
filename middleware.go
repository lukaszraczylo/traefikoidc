// Package traefikoidc provides OIDC authentication middleware for Traefik.
// This file holds ServeHTTP and the request pipeline.
package traefikoidc

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/utils"
)

// trackingWriter records whether this middleware committed a response, so the
// panic handler does not append an error body to one. It is never passed to
// next (see downstreamWriter), so it cannot see next's writes: calledNext makes
// the recover re-panic instead of answering.
type trackingWriter struct {
	http.ResponseWriter
	wroteHeader bool
	calledNext  bool
}

// Header is declared explicitly: Yaegi v0.16.1 does not count a promoted method
// in its interface check and refuses to load the plugin without it.
func (w *trackingWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *trackingWriter) WriteHeader(code int) {
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *trackingWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

func (w *trackingWriter) Flush() {
	w.wroteHeader = true
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *trackingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.wroteHeader = true
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *trackingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// downstreamWriter returns the writer to pass to next: the one trackingWriter
// wraps, because Yaegi's interop composes wrappers only for
// ResponseWriter+Hijacker, so an interpreted wrapper loses Flush and Unwrap
// (SSE fails). Every next.ServeHTTP call must use it. It also sets calledNext.
func downstreamWriter(rw http.ResponseWriter) http.ResponseWriter {
	if tw, ok := rw.(*trackingWriter); ok {
		tw.calledNext = true
		return tw.Unwrap()
	}
	return rw
}

// optionsPreflightWriter forwards status and headers but discards the body, for
// unauthenticated preflights (AllowUnauthenticatedPreflight). Any client can
// send Origin and Access-Control-Request-Method, so next must not be able to
// leak content that way. Methods are declared explicitly for Yaegi (see
// trackingWriter.Header).
type optionsPreflightWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *optionsPreflightWriter) Header() http.Header { return w.ResponseWriter.Header() }

// WriteHeader drops Content-Length: no body follows, and the client would wait
// for it.
func (w *optionsPreflightWriter) WriteHeader(code int) {
	w.wroteHeader = true
	w.ResponseWriter.Header().Del("Content-Length")
	w.ResponseWriter.WriteHeader(code)
}

// Write discards the body. It commits an implicit 200 through WriteHeader first,
// so Content-Length is removed for a handler that never calls WriteHeader.
func (w *optionsPreflightWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return len(b), nil
}

const (
	// maxInitWaiters bounds requests parked on initComplete while the IdP is down.
	maxInitWaiters = 512
	// Retry-After seconds when the init-wait queue is full.
	initWaitRetryAfter = "5"
)

// Why a request is forwarded without OIDC auth.
const (
	bypassReasonExcluded  = "excluded-url"
	bypassReasonSSE       = "sse"
	bypassReasonWebSocket = "websocket"
	bypassReasonOptions   = "options"
)

// isWebSocketUpgrade reports an RFC 6455 handshake. Browser WebSocket clients
// cannot follow an OIDC redirect, and frames after the upgrade skip middleware.
func isWebSocketUpgrade(req *http.Request) bool {
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, token := range strings.Split(req.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// shouldBypassAuth reports whether req skips OIDC authentication: excluded URL,
// SSE, WebSocket or an allowed preflight. Call it before waiting on
// t.initComplete, so excluded traffic never blocks on the provider.
func (t *TraefikOidc) shouldBypassAuth(req *http.Request) (bool, string) {
	// The token-mediating endpoint authenticates itself: no bypass may forward its
	// requests to the backend.
	if t.isTMBPath(req.URL.Path) {
		return false, ""
	}
	if !ambiguousPath(req.URL) && t.determineExcludedURL(req.URL.Path) {
		return true, bypassReasonExcluded
	}
	// By default an unauthenticated OPTIONS gets 401 like any method. The opt-in
	// AllowUnauthenticatedPreflight bypasses only real preflights (Origin and
	// Access-Control-Request-Method). That excludes an accidental bare OPTIONS, not
	// an attacker (see optionsPreflightWriter).
	if t.allowUnauthenticatedPreflight &&
		req.Method == http.MethodOptions &&
		req.Header.Get("Origin") != "" &&
		req.Header.Get("Access-Control-Request-Method") != "" {
		return true, bypassReasonOptions
	}
	if strings.Contains(req.Header.Get("Accept"), "text/event-stream") {
		return true, bypassReasonSSE
	}
	if isWebSocketUpgrade(req) {
		return true, bypassReasonWebSocket
	}
	return false, ""
}

// applyBypassUserHeaders requires a session on SSE and WebSocket bypasses and
// sets the identity headers. The tokens must be unrevoked and authentic (see
// streamTokensValid). On false, the int is the status to send (401, 403), or 0
// if the response is already written.
func (t *TraefikOidc) applyBypassUserHeaders(rw http.ResponseWriter, req *http.Request, reason string) (bool, int) {
	if t.sessionManager == nil {
		return false, http.StatusUnauthorized
	}

	session, err := t.sessionManager.GetSession(req)
	if err != nil {
		t.logger.Debugf("%s bypass: unable to load session: %v", reason, err)
		return false, http.StatusUnauthorized
	}
	defer session.returnToPoolSafely()

	if !session.GetAuthenticated() {
		t.logger.Debugf("%s bypass: rejecting request without authenticated session", reason)
		return false, http.StatusUnauthorized
	}

	// The session checks need the client id, which DCR sets during initialization.
	if !t.awaitProvider(rw, req) {
		return false, 0
	}

	if t.sessionRejected(session) {
		t.logger.Debugf("%s bypass: rejecting logged-out or foreign session", reason)
		return false, http.StatusUnauthorized
	}

	userIdentifier := session.GetUserIdentifier()
	if userIdentifier == "" {
		t.logger.Debugf("%s bypass: rejecting request, session has no user identifier", reason)
		return false, http.StatusUnauthorized
	}

	// Opt-in: refresh an expired session so that a revoked grant stops opening
	// streams. Only a definitive IdP rejection denies; outages keep forwarding. Keep
	// the full coordinator wait so a rotated refresh token is not dropped.
	if t.streamingRefresh && bypassTokenExpired(session) {
		if !t.refreshToken(rw, req, session) && !session.GetAuthenticated() {
			t.logger.Infof("User %s refresh rejected by IdP (bypass)", userIdentifier)
			return false, http.StatusUnauthorized
		}
	}

	if !t.streamTokensValid(session) {
		t.logger.Infof("User %s session token is revoked or not valid here (%s bypass)", userIdentifier, reason)
		return false, http.StatusUnauthorized
	}

	// Check IdP logout as the normal path does: this path forwards configured
	// headers, often a shared proxy secret.
	if t.loggedOutByIdP(session) {
		t.logger.Infof("User %s session invalidated via IdP-initiated logout (bypass)", userIdentifier)
		return false, http.StatusUnauthorized
	}

	// Enforce the user allowlist as the normal path does.
	if !t.isAllowedUser(userIdentifier) {
		t.logger.Infof("User %s is not authorized (bypass)", userIdentifier)
		return false, http.StatusForbidden
	}

	// Enforce allowedRolesAndGroups as forwardAuthorized does, with claims from the
	// same source (ID token, else access token).
	var claims map[string]interface{}
	var claimsErr error
	if len(t.allowedRolesAndGroups) > 0 || len(t.headerTemplates) > 0 {
		claims, claimsErr = t.bypassSessionClaims(session)
	}

	if len(t.allowedRolesAndGroups) > 0 {
		if claimsErr != nil || claims == nil {
			t.logger.Debugf("%s bypass: cannot read claims for role check (err=%v): %s", reason, claimsErr, userIdentifier)
			return false, http.StatusForbidden
		}
		groups, roles, extErr := t.extractGroupsAndRolesFromClaims(claims)
		if extErr != nil {
			t.logger.Debugf("%s bypass: role extraction failed for %s: %v", reason, userIdentifier, extErr)
			return false, http.StatusForbidden
		}
		allowed := false
		for _, roleOrGroup := range append(groups, roles...) {
			if _, ok := t.allowedRolesAndGroups[roleOrGroup]; ok {
				allowed = true
				break
			}
		}
		if !allowed {
			t.logger.Infof("User %s does not have any allowed roles or groups (bypass)", userIdentifier)
			return false, http.StatusForbidden
		}
	}

	// Strip inbound identity headers: a client can forge them, and this path sets
	// only the user ones. Do it before the sanitizing below, which may drop the
	// identifier.
	t.stripOwnedHeaders(req)

	// The identifier is IdP-controlled and may carry CRLF or delimiters. If unsafe,
	// omit the header but still allow the bypass.
	if safeIdentifier, ok := sanitizeHeaderClaimValue(userIdentifier, t.headerClaimMaxLen()); ok {
		req.Header.Set("X-Forwarded-User", safeIdentifier)
		if !t.minimalHeaders {
			req.Header.Set("X-Auth-Request-User", safeIdentifier)
		}
		t.logger.Debugf("%s bypass: forwarded user %s from session", reason, safeIdentifier)
	} else {
		t.logger.Debugf("%s bypass: dropping unsafe user-identifier header: %s", reason, headerClaimValueReason(userIdentifier, t.headerClaimMaxLen()))
	}

	// Backends that authenticate the proxy by configured headers need them on
	// upgrades too.
	if len(t.headerTemplates) > 0 {
		if claimsErr != nil {
			t.logger.Debugf("%s bypass: rendering header templates without claims: %v", reason, claimsErr)
		}
		t.applyHeaderTemplates(req, &principal{
			Source:       sourceSession,
			Identifier:   userIdentifier,
			AccessToken:  session.GetAccessToken(),
			IDToken:      session.GetIDToken(),
			RefreshToken: session.GetRefreshToken(),
			Claims:       claims,
		})
	}
	return true, 0
}

// bypassTokenExpired reports an expired access token, or ID token when the
// access token is opaque. exp is read unverified: the cookie is sealed and a
// verified refresh follows.
func bypassTokenExpired(session *SessionData) bool {
	for _, token := range []string{session.GetAccessToken(), session.GetIDToken()} {
		if token == "" {
			continue
		}
		jwt, err := parseJWT(token)
		if err != nil {
			continue
		}
		if exp, ok := jwt.Claims["exp"].(float64); ok {
			return !time.Now().Before(time.Unix(int64(exp), 0))
		}
	}
	return false
}

// bypassSessionClaims returns the ID token claims, else the access token claims,
// like the normal authorization path.
func (t *TraefikOidc) bypassSessionClaims(session *SessionData) (map[string]interface{}, error) {
	if t.extractClaimsFunc == nil {
		return nil, nil
	}
	// Explicit assignments: Yaegi can zero multi-value tail-call results.
	var claims map[string]interface{}
	var err error
	if session.GetIDToken() != "" {
		claims, err = session.GetIDTokenClaims(t.extractClaimsFunc)
	} else if accessToken := session.GetAccessToken(); accessToken != "" {
		claims, err = t.extractClaimsFunc(accessToken)
	}
	return claims, err
}

// Retry-After seconds of the 503 while provider metadata is unavailable.
// Background recovery retries every 5 to 60 seconds.
const metadataUnavailableRetryAfter = "10"

// shouldSkipGraceRefresh reports whether a proactive refresh can wait. It judges
// by the access token, which is forwarded downstream: a longer-lived ID token
// would let a stale access token through. An opaque access token falls back to
// the ID token.
func (t *TraefikOidc) shouldSkipGraceRefresh(session *SessionData) bool {
	return skipRefreshForTokens(session.GetAccessToken(), session.GetIDToken(), t.refreshGracePeriod)
}

// skipRefreshForTokens reports whether a proactive refresh can be skipped given
// the session's access and ID tokens.
func skipRefreshForTokens(accessToken, idToken string, grace time.Duration) bool {
	graceToken := accessToken
	graceJWT, graceErr := parseJWT(graceToken)
	if graceErr != nil || graceJWT == nil {
		graceToken = idToken
		graceJWT, graceErr = parseJWT(graceToken)
	}
	if graceJWT == nil || graceErr != nil {
		return false
	}
	expClaim, ok := graceJWT.Claims["exp"].(float64)
	if !ok {
		return false
	}
	expTimeObj := time.Unix(int64(expClaim), 0)
	return !expTimeObj.Before(time.Now().Add(grace))
}

// awaitProvider blocks until provider metadata is ready. When it cannot be, it
// answers the request and returns false.
func (t *TraefikOidc) awaitProvider(rw http.ResponseWriter, req *http.Request) bool {
	t.logger.Debug("Waiting for OIDC provider initialization...")

	if atomic.AddInt32(&t.initWaiters, 1) > maxInitWaiters {
		atomic.AddInt32(&t.initWaiters, -1)
		rw.Header().Set("Retry-After", initWaitRetryAfter)
		t.sendErrorResponse(rw, req, "OIDC provider initialization in progress - please try again later", http.StatusServiceUnavailable)
		return false
	}

	// NewTimer with Stop: time.After would hold a timer for 30s per request.
	initTimer := time.NewTimer(30 * time.Second)
	defer initTimer.Stop()

	select {
	case <-t.initComplete:
		atomic.AddInt32(&t.initWaiters, -1)
		// Read the snapshot, not metadataMu (RLock costs milliseconds under Yaegi). Fall
		// back to the field for tests that set it directly.
		var issuerURL string
		if snap := t.metadataSnap(); snap != nil {
			issuerURL = snap.IssuerURL
		} else {
			t.metadataMu.RLock()
			issuerURL = t.issuerURL
			t.metadataMu.RUnlock()
		}

		if issuerURL == "" {
			// Initialization failed: retry discovery at most every 30s; a CAS picks one
			// goroutine.
			nowNano := time.Now().UnixNano()
			last := atomic.LoadInt64(&t.lastMetadataRetryNano)
			shouldRetry := time.Duration(nowNano-last) >= 30*time.Second &&
				atomic.CompareAndSwapInt64(&t.lastMetadataRetryNano, last, nowNano)

			if shouldRetry && t.providerURL != "" {
				t.logger.Info("Attempting to recover OIDC provider metadata...")
				go t.attemptMetadataRecovery()
			}

			t.logger.Error("OIDC provider metadata initialization failed or incomplete")
			rw.Header().Set("Retry-After", metadataUnavailableRetryAfter)
			t.sendErrorResponse(rw, req, "OIDC provider metadata initialization failed - please check provider availability and configuration", http.StatusServiceUnavailable)
			return false
		}
	case <-req.Context().Done():
		atomic.AddInt32(&t.initWaiters, -1)
		t.logger.Debug("Request canceled while waiting for OIDC initialization")
		t.sendErrorResponse(rw, req, "Request canceled", http.StatusRequestTimeout)
		return false
	case <-initTimer.C:
		atomic.AddInt32(&t.initWaiters, -1)
		t.logger.Error("Timeout waiting for OIDC initialization")
		rw.Header().Set("Retry-After", metadataUnavailableRetryAfter)
		t.sendErrorResponse(rw, req, "Timeout waiting for OIDC provider initialization - please try again later", http.StatusServiceUnavailable)
		return false
	}
	return true
}

// ServeHTTP runs the OIDC flow: logout paths, bypasses, callback, session
// validation and refresh, header injection, forward.
func (t *TraefikOidc) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// Track commits for the panic handler.
	tw := &trackingWriter{ResponseWriter: rw}
	rw = tw
	// Recover panics and answer one 500, unless a response is committed. After
	// calledNext, next holds the real writer, so wroteHeader proves nothing: re-panic
	// the same value, and net/http or Traefik's recovery middleware answers 500 or
	// aborts. Returning normally would turn a failed request into an empty or
	// truncated 200.
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if r == http.ErrAbortHandler {
			// http.ErrAbortHandler (ReverseProxy on a mid-body failure) must abort the
			// connection: recovering it would end a truncated body as a clean 200. Under
			// Yaegi the == only matches a compiled panic, and the re-panicked value is no
			// longer the sentinel, so it is logged; the connection still aborts (see
			// cmd/yaegicheck).
			panic(r)
		}
		t.logger.Errorf("OIDC handler panic recovered: %v\n%s", r, debug.Stack())
		if tw.calledNext {
			panic(r)
		}
		if !tw.wroteHeader {
			// A panic 500 must not be cached.
			rw.Header().Set("Cache-Control", "no-store")
			rw.WriteHeader(http.StatusInternalServerError)
			_, _ = rw.Write([]byte("Internal Server Error"))
		}
	}()

	// Security headers go on every response this middleware authors.
	if t.securityHeadersApplier != nil {
		t.securityHeadersApplier(rw, req)
	} else {
		// Fallback to basic security headers
		rw.Header().Set("X-Frame-Options", "DENY")
		rw.Header().Set("X-Content-Type-Options", "nosniff")
		rw.Header().Set("X-XSS-Protection", "1; mode=block")
		rw.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	}

	t.logger.Debugf("Incoming request: %s %s", req.Method, req.URL.Path)

	// Logout runs before the init wait, so it works with the provider down.
	if req.URL.Path == t.logoutURLPath {
		t.logger.Debugf("Logout path matched early: %s", req.URL.Path)
		t.handleLogout(rw, req)
		return
	}

	if t.enableBackchannelLogout && t.backchannelLogoutPath != "" && req.URL.Path == t.backchannelLogoutPath {
		t.logger.Debug("Backchannel logout path matched")
		t.handleBackchannelLogout(rw, req)
		return
	}

	if t.enableFrontchannelLogout && t.frontchannelLogoutPath != "" && req.URL.Path == t.frontchannelLogoutPath {
		t.logger.Debug("Front-channel logout path matched")
		t.handleFrontchannelLogout(rw, req)
		return
	}

	if !strings.HasPrefix(req.URL.Path, "/health") {
		// CAS bootstrap: no lock on later requests.
		if atomic.CompareAndSwapInt32(&t.firstRequestStarted, 0, 1) {
			t.logger.Debug("Starting background tasks on first request")
			t.startTokenCleanup()

			if t.providerURL != "" &&
				atomic.CompareAndSwapInt32(&t.metadataRefreshStartedAtomic, 0, 1) {
				t.startMetadataRefresh(t.providerURL)
			}
		}
	}

	// Bypass runs before the init wait: excluded URLs must not block. SSE and
	// WebSocket need a verified session, as streams cannot follow a redirect.
	if bypass, reason := t.shouldBypassAuth(req); bypass {
		t.logger.Debugf("Bypassing OIDC for %s (%s)", req.URL.Path, reason)
		// Do not forward a client Authorization header on bypassed paths: with bearer
		// auth or stripAuthorizationHeader (default true) it must not reach backends or
		// their logs.
		if t.enableBearerAuth || t.stripAuthorizationHeader {
			req.Header.Del("Authorization")
		}
		switch reason {
		case bypassReasonExcluded:
			// Excluded URLs are public; still strip forged identity headers.
			t.stripOwnedHeaders(req)
			t.stripSessionCookies(req)
			t.next.ServeHTTP(downstreamWriter(rw), req)
		case bypassReasonSSE, bypassReasonWebSocket:
			// Require a session: else Accept: text/event-stream or an upgrade header alone
			// would reach the backend.
			if ok, status := t.applyBypassUserHeaders(rw, req, reason); !ok {
				if status == 0 {
					return
				}
				msg := "Authentication required"
				if status == http.StatusForbidden {
					msg = "Access denied"
				}
				t.sendErrorResponse(rw, req, msg, status)
				return
			}
			// The session check above needs the cookies.
			t.stripSessionCookies(req)
			t.next.ServeHTTP(downstreamWriter(rw), req)
		case bypassReasonOptions:
			// An unauthenticated preflight: the writer discards the body, so a forged one
			// cannot read protected content.
			t.stripOwnedHeaders(req)
			t.stripSessionCookies(req)
			t.next.ServeHTTP(&optionsPreflightWriter{ResponseWriter: downstreamWriter(rw)}, req)
		default:
			t.next.ServeHTTP(downstreamWriter(rw), req)
		}
		return
	}

	if !t.awaitProvider(rw, req) {
		return
	}

	t.sessionManager.CleanupOldCookies(rw, req)

	// Token-mediating endpoints accept only the session cookie, so they come before
	// the bearer branch and the redirect flow.
	if t.isTMBPath(req.URL.Path) {
		t.handleTMB(rw, req)
		return
	}

	// Bearer auth runs after init (it needs issuer, JWKS and audience) and after
	// bypass. Cookie-vs-bearer precedence is configurable; cookie wins by default.
	if t.enableBearerAuth {
		if _, hasBearer := detectBearerToken(req); hasBearer {
			cookiePresent := t.hasSessionCookie(req)
			if !cookiePresent || t.bearerOverridesCookie {
				if cookiePresent {
					t.logger.Infof("Both Authorization: Bearer and session cookie present on %s; bearer-wins per BearerOverridesCookie=true", req.URL.Path)
				}
				t.handleBearerRequest(rw, req)
				return
			}
			t.logger.Infof("Both Authorization: Bearer and session cookie present on %s; cookie-wins (default); bearer ignored", req.URL.Path)
		}
	}

	session, err := t.sessionManager.GetSession(req)
	if err != nil {
		t.logger.Errorf("Error getting session: %v. Initiating authentication.", err)
		cleanReq := req.Clone(req.Context())
		session, _ = t.sessionManager.GetSession(cleanReq) // Safe to ignore: error already logged, proceeding with new session
		if session != nil {
			if clearErr := session.Clear(cleanReq, rw); clearErr != nil {
				t.logger.Errorf("Error clearing potentially corrupted session: %v", clearErr)
			}
			// Clear returned the session to the pool: drop the pointer, or a concurrent
			// request could share it. A new one is acquired below.
			session = nil
		}
		if session == nil {
			// The cookie is past sessionMaxAge, so GetSession returns nil: use a clean
			// session and log in again instead of a 500.
			session = t.sessionManager.newSession(cleanReq)
			if session == nil {
				t.logger.Error("Critical session error: Failed to get even a new session.")
				t.sendErrorResponse(rw, req, "Critical session error", http.StatusInternalServerError)
				return
			}
			defer session.returnToPoolSafely()
			t.logger.Infof("Session expired or unreadable; re-initiating authentication")
		}
		// Sub-resource requests must not redirect: they would overwrite the in-flight
		// CSRF and nonce.
		if t.isAjaxRequest(req) || t.isNonNavigationRequest(req) {
			t.sendErrorResponse(rw, req, "Authentication required", http.StatusUnauthorized)
			return
		}
		scheme := utils.DetermineScheme(req, t.forceHTTPS)
		host := utils.DetermineHost(req)
		redirectURL := buildFullURL(scheme, host, t.redirURLPath)
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	// Release by generation: the paths below may Clear this object and acquire a new
	// one, and a plain deferred return could then release another request's session.
	sessionGen := session.ownerGeneration()
	defer session.returnToPoolIfOwner(sessionGen)

	scheme := utils.DetermineScheme(req, t.forceHTTPS)
	host := utils.DetermineHost(req)
	redirectURL := buildFullURL(scheme, host, t.redirURLPath)

	// Snapshot the session once (one RLock) for the handler chain.
	rs := (&requestState{
		scheme:      scheme,
		host:        host,
		redirectURL: redirectURL,
		next:        t.next,
		metadata:    t.metadataSnap(),
	}).captureSession(session)

	t.logger.Debugf("Checking callback URL match: request_path=%q, configured_callback=%q", req.URL.Path, t.redirURLPath)
	if req.URL.Path == t.redirURLPath {
		t.logger.Debugf("Callback URL matched, processing OIDC callback (redirect_url=%s)", redirectURL)
		// Only GET: handleCallback reads the query string (no form_post), and a HEAD or
		// other probe must not consume the one-time state and code.
		if req.Method != http.MethodGet {
			t.logger.Debugf("Callback requested with method %s (want GET); returning 405", req.Method)
			rw.Header().Set("Cache-Control", "no-store")
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		t.handleCallback(rw, req, redirectURL)
		return
	}
	t.logger.Debugf("Callback URL did not match (request_path=%q != configured=%q), continuing auth flow", req.URL.Path, t.redirURLPath)

	// Validation reads the snapshot. A logged-out or foreign session takes the
	// expired path: no refresh, new login.
	authenticated, needsRefresh, expired := false, false, true
	if !t.sessionRejected(session) {
		authenticated, needsRefresh, expired = t.isUserAuthenticatedRS(rs)
	}

	if expired {
		// AJAX and sub-resource requests get 401: a redirect would overwrite the
		// session's CSRF and nonce.
		if t.isAjaxRequest(req) || t.isNonNavigationRequest(req) {
			t.logger.Debug("Session token expired on AJAX/sub-resource request, sending 401")
			t.sendErrorResponse(rw, req, "Authentication required", http.StatusUnauthorized)
			return
		}
		t.logger.Debug("Session token is definitively expired or invalid, initiating re-auth")
		t.handleExpiredToken(rw, req, session, redirectURL)
		return
	}

	userIdentifier := rs.userIdentifier
	if authenticated && userIdentifier != "" {
		if !t.isAllowedUser(userIdentifier) {
			t.logger.Infof("User %s is not authorized", userIdentifier)
			errorMsg := fmt.Sprintf("Access denied: You are not authorized to access this resource. To log out, visit: %s", t.logoutURLPath)
			t.sendErrorResponse(rw, req, errorMsg, http.StatusForbidden)
			return
		}
	}

	if authenticated && !needsRefresh {
		t.logger.Debug("User authenticated and token valid, proceeding to process authorized request")
		// Do not validate the access token again here: Azure access tokens look like
		// JWTs but cannot be verified.
		t.processAuthorizedRequestRS(rw, req, rs)
		return
	}

	refreshTokenPresent := rs.refreshToken != ""

	// 401 instead of redirect for AJAX and sub-resource requests; only top-level
	// navigations start a login.
	isAjaxRequest := t.isAjaxRequest(req) || t.isNonNavigationRequest(req)

	refreshTokenExpired := refreshTokenPresent && t.isRefreshTokenExpired(session)

	shouldAttemptRefresh := needsRefresh && refreshTokenPresent && !refreshTokenExpired

	if isAjaxRequest && refreshTokenExpired {
		t.logger.Debug("AJAX request with expired refresh token, returning 401")
		t.sendErrorResponse(rw, req, "Session expired", http.StatusUnauthorized)
		return
	}

	if shouldAttemptRefresh {
		// Skip the refresh only when authenticated: the skip reads exp without verifying
		// anything, so it must not forward an unauthenticated session.
		if authenticated && t.shouldSkipGraceRefresh(session) {
			t.logger.Debug("Token is valid and outside grace period, skipping refresh")
			t.processAuthorizedRequest(rw, req, session, redirectURL)
			return
		}

		if needsRefresh && authenticated {
			t.logger.Debug("Session token needs proactive refresh, attempting refresh")
		} else if needsRefresh && !authenticated {
			t.logger.Debug("ID token invalid/expired, but refresh token found. Attempting refresh.")
		}

		refreshed := t.refreshToken(rw, req, session)
		if refreshed {
			userIdentifier = session.GetUserIdentifier()
			if userIdentifier != "" && !t.isAllowedUser(userIdentifier) {
				t.logger.Infof("User with refreshed token %s is not authorized", userIdentifier)
				errorMsg := fmt.Sprintf("Access denied: You are not authorized to access this resource. To log out, visit: %s", t.logoutURLPath)
				t.sendErrorResponse(rw, req, errorMsg, http.StatusForbidden)
				return
			}

			t.logger.Debug("Token refresh successful, proceeding to process authorized request")
			t.processAuthorizedRequest(rw, req, session, redirectURL)
			return
		}

		t.logger.Debug("Token refresh failed, requiring re-authentication")
		if isAjaxRequest {
			t.logger.Debug("AJAX request with failed token refresh, sending 401 Unauthorized")
			t.sendErrorResponse(rw, req, "Token refresh failed", http.StatusUnauthorized)
		} else {
			t.logger.Debug("Browser request with failed token refresh, initiating re-auth")
			// Reset so the failed refresh does not count as a redirect loop.
			session.ResetRedirectCount()
			t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		}
		return
	}

	t.logger.Debugf("Initiating full OIDC authentication flow (authenticated=%v, needsRefresh=%v, refreshTokenPresent=%v)", authenticated, needsRefresh, refreshTokenPresent)

	if isAjaxRequest {
		t.logger.Debug("AJAX request requires authentication, sending 401 Unauthorized")
		t.sendErrorResponse(rw, req, "Authentication required", http.StatusUnauthorized)
		return
	}

	session.ResetRedirectCount()
	t.defaultInitiateAuthentication(rw, req, session, redirectURL)
}

// processAuthorizedRequestRS checks an authenticated cookie session (identifier,
// IdP logout, claims), saves dirty state and calls forwardAuthorized, reading the
// rs snapshot to avoid RLocks. The session pointer is used only for writes.
func (t *TraefikOidc) processAuthorizedRequestRS(rw http.ResponseWriter, req *http.Request, rs *requestState) {
	session := rs.session
	redirectURL := rs.redirectURL
	userIdentifier := rs.userIdentifier
	if userIdentifier == "" {
		t.logger.Info("No user identifier found in session during final processing, initiating re-auth")
		session.ResetRedirectCount()
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	idToken := rs.idToken
	if t.enableBackchannelLogout || t.enableFrontchannelLogout {
		if idToken != "" {
			sid, sub, createdAt := t.invalidationInputs(idToken, session)
			if t.isSessionInvalidated(sid, sub, createdAt) {
				t.logger.Infof("Session for user %s has been invalidated via IdP-initiated logout", userIdentifier)
				if err := session.Clear(req, rw); err != nil {
					t.logger.Errorf("Error clearing invalidated session: %v", err)
				}
				// Clear already pooled the session: acquire an owned one before writing the
				// re-auth challenge into it.
				ns, gerr := t.sessionManager.GetSession(req)
				if gerr != nil {
					t.logger.Errorf("Error creating session for re-authentication: %v", gerr)
					t.sendErrorResponse(rw, req, "Failed to start re-authentication", http.StatusInternalServerError)
					return
				}
				ns.ResetRedirectCount()
				t.defaultInitiateAuthentication(rw, req, ns, redirectURL)
				ns.returnToPoolSafely()
				return
			}
		}
	}

	// SessionData caches the parsed claims.
	var (
		idClaims    map[string]interface{}
		idClaimsErr error
	)
	if idToken != "" {
		idClaims, idClaimsErr = session.GetIDTokenClaims(t.extractClaimsFunc)
	}

	var (
		groupClaims    map[string]interface{}
		groupClaimsErr error
	)
	if idToken != "" {
		groupClaims, groupClaimsErr = idClaims, idClaimsErr
	} else if rs.accessToken != "" {
		groupClaims, groupClaimsErr = t.extractClaimsFunc(rs.accessToken)
	} else if len(t.allowedRolesAndGroups) > 0 {
		t.logger.Error("No token available but roles/groups checks are required")
		session.ResetRedirectCount()
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	if groupClaimsErr != nil && len(t.allowedRolesAndGroups) > 0 {
		t.logger.Errorf("Failed to extract claims for roles/groups check: %v", groupClaimsErr)
		session.ResetRedirectCount()
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	// Save before forwardAuthorized writes the response.
	if session.IsDirty() {
		if err := session.Save(req, rw); err != nil {
			t.logger.Errorf("Failed to save session after processing headers: %v", err)
		}
	} else {
		t.logger.Debug("Session not dirty, skipping save in processAuthorizedRequest")
	}

	p := &principal{
		Source:       sourceSession,
		Identifier:   userIdentifier,
		AccessToken:  rs.accessToken,
		IDToken:      idToken,
		RefreshToken: rs.refreshToken,
		Claims:       groupClaims,
	}

	t.forwardAuthorized(rw, req, p)
}

// processAuthorizedRequest is processAuthorizedRequestRS reading from the
// session.
func (t *TraefikOidc) processAuthorizedRequest(rw http.ResponseWriter, req *http.Request, session *SessionData, redirectURL string) {
	userIdentifier := session.GetUserIdentifier()
	if userIdentifier == "" {
		t.logger.Info("No user identifier found in session during final processing, initiating re-auth")
		session.ResetRedirectCount()
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	if t.enableBackchannelLogout || t.enableFrontchannelLogout {
		idToken := session.GetIDToken()
		if idToken != "" {
			sid, sub, createdAt := t.invalidationInputs(idToken, session)
			if t.isSessionInvalidated(sid, sub, createdAt) {
				t.logger.Infof("Session for user %s has been invalidated via IdP-initiated logout", userIdentifier)
				if err := session.Clear(req, rw); err != nil {
					t.logger.Errorf("Error clearing invalidated session: %v", err)
				}
				// Clear already pooled the session: acquire an owned one before writing the
				// re-auth challenge into it.
				ns, gerr := t.sessionManager.GetSession(req)
				if gerr != nil {
					t.logger.Errorf("Error creating session for re-authentication: %v", gerr)
					t.sendErrorResponse(rw, req, "Failed to start re-authentication", http.StatusInternalServerError)
					return
				}
				ns.ResetRedirectCount()
				t.defaultInitiateAuthentication(rw, req, ns, redirectURL)
				ns.returnToPoolSafely()
				return
			}
		}
	}

	// SessionData caches the parsed claims.
	idToken := session.GetIDToken()
	var (
		idClaims    map[string]interface{}
		idClaimsErr error
	)
	if idToken != "" {
		idClaims, idClaimsErr = session.GetIDTokenClaims(t.extractClaimsFunc)
	}

	// Groups and roles come from the ID token, else the access token (providers with
	// opaque ID tokens).
	var (
		groupClaims    map[string]interface{}
		groupClaimsErr error
	)
	if idToken != "" {
		groupClaims, groupClaimsErr = idClaims, idClaimsErr
	} else if accessToken := session.GetAccessToken(); accessToken != "" {
		groupClaims, groupClaimsErr = t.extractClaimsFunc(accessToken)
	} else if len(t.allowedRolesAndGroups) > 0 {
		t.logger.Error("No token available but roles/groups checks are required")
		session.ResetRedirectCount()
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	if groupClaimsErr != nil && len(t.allowedRolesAndGroups) > 0 {
		// Re-authenticate rather than 403: a new token may carry usable claims. The
		// bearer path answers 401.
		t.logger.Errorf("Failed to extract claims for roles/groups check: %v", groupClaimsErr)
		session.ResetRedirectCount()
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
		return
	}

	// Save before next runs: afterwards Set-Cookie cannot reach the client.
	if session.IsDirty() {
		if err := session.Save(req, rw); err != nil {
			t.logger.Errorf("Failed to save session after processing headers: %v", err)
		}
	} else {
		t.logger.Debug("Session not dirty, skipping save in processAuthorizedRequest")
	}

	// ID token claims drive templates and roles, else access token claims.
	p := &principal{
		Source:       sourceSession,
		Identifier:   userIdentifier,
		AccessToken:  session.GetAccessToken(),
		IDToken:      idToken,
		RefreshToken: session.GetRefreshToken(),
		Claims:       groupClaims,
	}

	t.forwardAuthorized(rw, req, p)
}

// headerTemplateMaxLen bounds a rendered header template: enough for a bearer
// JWT.
const headerTemplateMaxLen = 8192

// noValueSentinel is what text/template renders for a missing interface map key.
const noValueSentinel = "<no value>"

// noValueTokenRe matches the sentinel only as a whole token, so a claim that
// contains it survives.
var noValueTokenRe = regexp.MustCompile(`(^|[^0-9A-Za-z])` + regexp.QuoteMeta(noValueSentinel) + `([^0-9A-Za-z]|$)`)

// stripNoValueSentinels removes whole-token missing-key placeholders.
func stripNoValueSentinels(s string) string {
	return noValueTokenRe.ReplaceAllString(s, "${1}${2}")
}

// headerClaimMaxLen is maxIdentifierLength, default 256, shared by both auth
// paths.
func (t *TraefikOidc) headerClaimMaxLen() int {
	if t.maxIdentifierLength > 0 {
		return t.maxIdentifierLength
	}
	return 256
}

// sanitizeHeaderClaimList drops values that fail claim sanitizing, so a comma
// cannot inject entries into a joined header. Values are never logged.
func (t *TraefikOidc) sanitizeHeaderClaimList(values []string, headerName string) []string {
	if len(values) == 0 {
		return nil
	}
	safe := make([]string, 0, len(values))
	for _, v := range values {
		if clean, ok := sanitizeHeaderClaimValue(v, t.headerClaimMaxLen()); ok {
			safe = append(safe, clean)
		} else {
			t.logger.Debugf("Dropping %s entry: value failed claim sanitization", headerName)
		}
	}
	return safe
}

// joinBoundedClaimHeader joins values with commas up to headerTemplateMaxLen in
// total, keeping the leading ones: an unbounded group list would cause 431. ""
// means drop the header.
func joinBoundedClaimHeader(values []string) string {
	if len(values) == 0 {
		return ""
	}
	var b strings.Builder
	for _, v := range values {
		sep := 0
		if b.Len() > 0 {
			sep = 1 // leading comma
		}
		if b.Len()+sep+len(v) > headerTemplateMaxLen {
			break
		}
		if sep > 0 {
			b.WriteByte(',')
		}
		b.WriteString(v)
	}
	return b.String()
}

// dropInboundTemplated removes a client-supplied templated header, so a skipped
// render leaves it absent. Identity headers and Authorization are left alone.
func dropInboundTemplated(req *http.Request, name string) {
	canon := http.CanonicalHeaderKey(name)
	if canon == "Authorization" {
		return
	}
	for _, h := range identityHeaders {
		if canon == http.CanonicalHeaderKey(h) {
			return
		}
	}
	req.Header.Del(canon)
}

// applyHeaderTemplates renders the configured header templates for p onto req.
func (t *TraefikOidc) applyHeaderTemplates(req *http.Request, p *principal) {
	if len(t.headerTemplates) == 0 {
		return
	}
	// Nil p.Claims renders .Claims.* empty.
	templateData := map[string]interface{}{
		"AccessToken":  p.AccessToken,
		"IDToken":      p.IDToken,
		"IdToken":      p.IDToken, // documented spelling (README/CONFIGURATION); alias so {{.IdToken}} renders (issue #149 review)
		"RefreshToken": p.RefreshToken,
	}
	safeClaims := t.listSafeClaims(p.Claims)

	for headerName, tmpl := range t.headerTemplates {
		dropInboundTemplated(req, headerName)
		templateData["Claims"] = safeClaims
		if tmpl.Tree != nil && jsonOnlyTemplate(tmpl.Tree.Root) {
			templateData["Claims"] = p.Claims
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, templateData); err != nil {
			t.logger.Errorf("Failed to execute template for header %s: %v", headerName, err)
			continue
		}
		headerValue := buf.String()
		// text/template renders a missing interface map key as "<no value>" despite
		// missingkey=zero.
		if strings.Contains(headerValue, noValueSentinel) {
			headerValue = stripNoValueSentinels(headerValue)
		}
		// Setting "" would overwrite an identity header already set.
		if headerValue == "" {
			t.logger.Debugf("Skipping templated header %s: rendered value is empty", headerName)
			continue
		}
		// Claim-derived output is attacker-influenced: drop the header on control or
		// bidi runes or excess length. Never log the value.
		if reason := headerValueReason(headerValue, headerTemplateMaxLen); reason != "" {
			if reason == headerReasonTooLong {
				t.logger.Errorf("Dropping templated header %s: rendered value exceeds %d bytes", headerName, headerTemplateMaxLen)
			} else {
				t.logger.Debugf("Dropping templated header %s: value failed sanitization (%s)", headerName, reason)
			}
			continue
		}
		req.Header.Set(headerName, headerValue)
		// Never log the value: it often carries the access token.
		t.logger.Debugf("Set templated header %s (%d bytes)", headerName, len(headerValue))
	}
}

// forwardAuthorized is the post-auth pipeline of the session and bearer paths:
// role/group gate, identity headers, templates, security headers, cookie and
// Authorization stripping, next. The caller must save the session first.
func (t *TraefikOidc) forwardAuthorized(rw http.ResponseWriter, req *http.Request, p *principal) {
	// Strip inbound identity headers first: a forged one would survive wherever no
	// value is computed.
	t.stripOwnedHeaders(req)

	var (
		groups, roles []string
		extractErr    error
	)
	if p.Claims != nil {
		groups, roles, extractErr = t.extractGroupsAndRolesFromClaims(p.Claims)
		if extractErr != nil && len(t.allowedRolesAndGroups) > 0 {
			// Bearer path only: the session path handles claim errors earlier.
			t.logger.Errorf("Failed to extract groups and roles: %v", extractErr)
			t.sendErrorResponse(rw, req, "Access denied", http.StatusForbidden)
			return
		}
		if extractErr == nil {
			// Sanitize each value (header and comma injection). minimalHeaders omits the
			// group and role headers, the largest ones, against 431; the
			// allowedRolesAndGroups gate still applies.
			if !t.minimalHeaders {
				if safeGroups := t.sanitizeHeaderClaimList(groups, "X-User-Groups"); len(safeGroups) > 0 {
					if gh := joinBoundedClaimHeader(safeGroups); gh != "" {
						req.Header.Set("X-User-Groups", gh)
					}
				}
				if safeRoles := t.sanitizeHeaderClaimList(roles, "X-User-Roles"); len(safeRoles) > 0 {
					if rh := joinBoundedClaimHeader(safeRoles); rh != "" {
						req.Header.Set("X-User-Roles", rh)
					}
				}
			}
		}
	}

	// The bearer path has no earlier allowlist check, so enforce it here.
	if p.Source == sourceBearer && !t.isAllowedBearerUser(p.Identifier) {
		t.logger.Infof("Bearer user %s is not in allowed users or domains", p.Identifier)
		errorMsg := fmt.Sprintf("Access denied: User not allowed. To log out, visit: %s", t.logoutURLPath)
		t.sendErrorResponse(rw, req, errorMsg, http.StatusForbidden)
		return
	}

	if len(t.allowedRolesAndGroups) > 0 {
		allowed := false
		for _, roleOrGroup := range append(groups, roles...) {
			if _, ok := t.allowedRolesAndGroups[roleOrGroup]; ok {
				allowed = true
				break
			}
		}
		if !allowed {
			t.logger.Infof("User %s does not have any allowed roles or groups", p.Identifier)
			errorMsg := fmt.Sprintf("Access denied: You do not have any of the allowed roles or groups. To log out, visit: %s", t.logoutURLPath)
			t.sendErrorResponse(rw, req, errorMsg, http.StatusForbidden)
			return
		}
	}

	// The session path does not sanitize the identifier earlier: drop the header if
	// unsafe.
	safeIdentifier, identifierOK := sanitizeHeaderClaimValue(p.Identifier, t.headerClaimMaxLen())
	if identifierOK {
		req.Header.Set("X-Forwarded-User", safeIdentifier)
	} else {
		t.logger.Debugf("Dropping X-Forwarded-User header: identifier failed claim sanitization")
	}

	// minimalHeaders skips extra headers against 431 errors.
	if !t.minimalHeaders {
		req.Header.Set("X-Auth-Request-Redirect", req.URL.RequestURI())
		if identifierOK {
			req.Header.Set("X-Auth-Request-User", safeIdentifier)
		} else {
			t.logger.Debugf("Dropping X-Auth-Request-User header: identifier failed claim sanitization")
		}
		if p.IDToken != "" {
			// A JWT over headerTemplateMaxLen is dropped, not truncated, to stay under proxy
			// header limits.
			if len(p.IDToken) > headerTemplateMaxLen {
				t.logger.Debugf("Dropping X-Auth-Request-Token header: ID token length %d exceeds %d", len(p.IDToken), headerTemplateMaxLen)
			} else {
				req.Header.Set("X-Auth-Request-Token", p.IDToken)
			}
		}
	}

	// Drop the client's Authorization when configured, so it cannot outrank
	// X-Forwarded-User downstream. Before the templates, so an Authorization template
	// can set it again.
	if t.stripAuthorizationHeader {
		req.Header.Del("Authorization")
	}

	t.applyHeaderTemplates(req, p)

	t.stripSessionCookies(req)

	t.logger.Debugf("Request authorized for user %s (source=%d), forwarding to next handler", p.Identifier, p.Source)

	t.next.ServeHTTP(downstreamWriter(rw), req)
}

// stripSessionCookies removes this middleware's cookies before forwarding when
// stripAuthCookies is set: large ones cause 431.
func (t *TraefikOidc) stripSessionCookies(req *http.Request) {
	if !t.stripAuthCookies || t.sessionManager == nil {
		return
	}
	prefix := strings.TrimPrefix(t.sessionManager.GetCookiePrefix(), hostCookiePrefix)
	if !strings.Contains(strings.Join(req.Header["Cookie"], ";"), prefix) {
		return
	}
	removeCookies(req, prefix)
	removeCookies(req, hostCookiePrefix+prefix)
}
