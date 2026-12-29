package traefikoidc

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// redactAuthorizeURLForLog redacts an authorize URL for logging: redactCallbackURL
// does not cover nonce and code_challenge, so this redacts them too.
func redactAuthorizeURLForLog(rawURL string) string {
	redacted := redactCallbackURL(rawURL)
	u, err := url.Parse(redacted)
	if err != nil {
		return redacted
	}
	q := u.Query()
	for _, k := range []string{"nonce", "code_challenge"} {
		if q.Get(k) != "" {
			q.Set(k, "[REDACTED]")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// validateRedirectCount counts a redirect; past the limit it resets the count,
// answers 508 and returns an error.
func (t *TraefikOidc) validateRedirectCount(session *SessionData, rw http.ResponseWriter, req *http.Request) error {
	const maxRedirects = 5
	redirectCount := session.GetRedirectCount()
	if redirectCount >= maxRedirects {
		t.logger.Errorf("Maximum redirect limit (%d) exceeded, possible redirect loop detected", maxRedirects)
		session.ResetRedirectCount()
		// Save the reset: otherwise the cookie keeps the maximum and every later
		// request gets 508 for the life of the session.
		if err := session.Save(req, rw); err != nil {
			t.logger.Errorf("Failed to save session after redirect reset: %v", err)
		}
		t.sendErrorResponse(rw, req, "Authentication failed: Too many redirects", http.StatusLoopDetected)
		return fmt.Errorf("redirect limit exceeded")
	}

	session.IncrementRedirectCount()
	return nil
}

// generatePKCEParameters generates PKCE code verifier and challenge if PKCE is enabled
func (t *TraefikOidc) generatePKCEParameters() (string, string, error) {
	if !t.enablePKCE {
		return "", "", nil
	}

	codeVerifier, err := generateCodeVerifier()
	if err != nil {
		return "", "", fmt.Errorf("failed to generate code verifier: %w", err)
	}

	codeChallenge := deriveCodeChallenge(codeVerifier)
	t.logger.Debugf("PKCE enabled, generated code challenge")

	return codeVerifier, codeChallenge, nil
}

// prepareSessionForAuthentication clears the session and stores the state of a new login. It does not save.
func (t *TraefikOidc) prepareSessionForAuthentication(session *SessionData, csrfToken, nonce, codeVerifier, incomingPath string) {
	_ = session.SetAuthenticated(false) // Safe to ignore: clearing authentication state on new flow
	session.SetUserIdentifier("")
	session.SetAccessToken("")
	session.SetRefreshToken("")
	session.SetIDToken("")
	session.SetNonce("")
	session.SetCodeVerifier("")

	session.SetCSRF(csrfToken)
	session.SetNonce(nonce)
	if t.enablePKCE && codeVerifier != "" {
		session.SetCodeVerifier(codeVerifier)
	}
	session.SetIncomingPath(incomingPath)
	t.logger.Debugf("Storing incoming path: %s", incomingPath)
}

// rateLimitPerSourceAuth applies the optional per-source throttle at an OIDC gate.
// It returns true after it answers 429; the caller must then return.
func (t *TraefikOidc) rateLimitPerSourceAuth(rw http.ResponseWriter, req *http.Request) bool {
	if t.perSourceLimiter == nil {
		return false
	}
	if t.perSourceLimiter.allow(req) {
		return false
	}
	rw.Header().Set("Retry-After", "1")
	t.sendErrorResponse(rw, req, "Too many authentication attempts, please try again shortly", http.StatusTooManyRequests)
	return true
}

func (t *TraefikOidc) defaultInitiateAuthentication(rw http.ResponseWriter, req *http.Request, session *SessionData, redirectURL string) {
	t.logger.Debugf("Initiating new OIDC authentication flow for request: %s", req.URL.RequestURI())

	// One source must not start unlimited IdP round-trips or drain the shared token bucket.
	if t.rateLimitPerSourceAuth(rw, req) {
		return
	}

	if err := t.validateRedirectCount(session, rw, req); err != nil {
		return
	}

	csrfToken, err := newUUIDv4()
	if err != nil {
		t.logger.Errorf("Failed to generate CSRF token: %v", err)
		http.Error(rw, "Failed to generate CSRF token", http.StatusInternalServerError)
		return
	}
	nonce, err := generateNonce()
	if err != nil {
		t.logger.Errorf("Failed to generate nonce: %v", err)
		http.Error(rw, "Failed to generate nonce", http.StatusInternalServerError)
		return
	}

	codeVerifier, codeChallenge, err := t.generatePKCEParameters()
	if err != nil {
		t.logger.Errorf("Failed to generate PKCE parameters: %v", err)
		http.Error(rw, "Failed to generate PKCE parameters", http.StatusInternalServerError)
		return
	}

	// Build the URL before the session changes: a failure must keep a valid session,
	// and an empty Location makes browsers reload into a redirect loop until 508.
	authURL := t.buildAuthURL(redirectURL, csrfToken, nonce, codeChallenge)
	if authURL == "" {
		t.logger.Errorf("Failed to build provider authorize URL; aborting login flow")
		http.Error(rw, "Failed to build provider authorize URL", http.StatusInternalServerError)
		return
	}

	// DCR may not have produced a client_id yet. Check before
	// prepareSessionForAuthentication, so a 503 leaves the session unchanged.
	// clientCredentials snapshots it because DCR rewrites it at runtime.
	clientID, _, _, _, _ := t.clientCredentials()
	if t.dcrConfig != nil && t.dcrConfig.Enabled && clientID == "" {
		t.logger.Errorf("OIDC dynamic client registration has not produced a client_id; refusing to redirect to provider")
		http.Error(rw, "Identity provider registration pending", http.StatusServiceUnavailable)
		return
	}

	t.prepareSessionForAuthentication(session, csrfToken, nonce, codeVerifier, req.URL.RequestURI())

	// The callback must reuse this exact redirect_uri, not rebuild it from a
	// client-controllable X-Forwarded-Host.
	session.SetRedirectURL(redirectURL)

	session.MarkDirty()

	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("Failed to save session before redirecting to provider: %v", err)
		http.Error(rw, "Failed to save session", http.StatusInternalServerError)
		return
	}

	// CSRF state and nonce are single-use secrets: do not log them.
	t.logger.Debug("Session saved before redirect")

	t.logger.Debugf("Redirecting user to OIDC provider: %s", redactAuthorizeURLForLog(authURL))

	// A cached 302 to the IdP could replay a stale authorize URL.
	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, req, authURL, http.StatusFound)
}

// clearOneTimeAuthState clears and saves CSRF, nonce and PKCE verifier after a
// failed callback, so a replayed callback cannot exchange a code again.
func (t *TraefikOidc) clearOneTimeAuthState(session *SessionData, req *http.Request, rw http.ResponseWriter) {
	session.SetCSRF("")
	session.SetNonce("")
	session.SetCodeVerifier("")
	if saveErr := session.Save(req, rw); saveErr != nil {
		t.logger.Errorf("Failed to save session after callback failure: %v", saveErr)
	}
}

func (t *TraefikOidc) handleCallback(rw http.ResponseWriter, req *http.Request, redirectURL string) {
	// Throttle per source: each callback costs a code exchange with the IdP.
	if t.rateLimitPerSourceAuth(rw, req) {
		return
	}

	session, err := t.sessionManager.GetSession(req)
	if err != nil {
		t.logger.Errorf("Session error during callback: %v", err)
		t.sendErrorResponse(rw, req, "Session error during callback", http.StatusInternalServerError)
		return
	}
	defer session.returnToPoolSafely()

	t.logger.Debugf("Handling callback, URL: %s", redactCallbackURL(req.URL.String()))

	if req.URL.Query().Get("error") != "" {
		errorDescription := req.URL.Query().Get("error_description")
		if errorDescription == "" {
			errorDescription = req.URL.Query().Get("error")
		}
		// error and error_description are attacker-controlled: strip newlines (log
		// injection) and bound the length before logging or echoing them.
		sanitizeErr := func(s string) string {
			s = strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
			const maxErrLen = 512
			if len(s) > maxErrLen {
				s = s[:maxErrLen]
			}
			return s
		}
		t.logger.Errorf("Authentication error from provider during callback: %s - %s", sanitizeErr(req.URL.Query().Get("error")), sanitizeErr(errorDescription))
		t.sendErrorResponse(rw, req, fmt.Sprintf("Authentication error from provider: %s", sanitizeErr(errorDescription)), http.StatusBadRequest)
		return
	}

	state := req.URL.Query().Get("state")
	if state == "" {
		t.logger.Error("No state in callback")
		t.sendErrorResponse(rw, req, "State parameter missing in callback", http.StatusBadRequest)
		return
	}

	csrfToken := session.GetCSRF()
	if csrfToken == "" {
		t.logger.Errorf("CSRF token missing in session during callback. Authenticated: %v, Request URL: %s",
			session.GetAuthenticated(), redactCallbackURL(req.URL.String()))

		cookie, err := req.Cookie("_oidc_raczylo_m")
		if err != nil {
			t.logger.Errorf("Main session cookie not found in request: %v", err)
		} else {
			t.logger.Errorf("Main session cookie exists but CSRF token is empty. Cookie value length: %d", len(cookie.Value))
		}

		t.sendErrorResponse(rw, req, "CSRF token missing in session", http.StatusBadRequest)
		return
	}

	if !constantTimeStringCompare(state, csrfToken) {
		t.logger.Error("State parameter does not match CSRF token in session during callback")
		t.sendErrorResponse(rw, req, "Invalid state parameter (CSRF mismatch)", http.StatusBadRequest)
		return
	}

	code := req.URL.Query().Get("code")
	if code == "" {
		t.logger.Error("No code in callback")
		t.sendErrorResponse(rw, req, "No authorization code received in callback", http.StatusBadRequest)
		return
	}

	codeVerifier := session.GetCodeVerifier()
	if t.enablePKCE && codeVerifier == "" {
		t.logger.Error("PKCE is enabled but code verifier is missing from session during callback")
		t.sendErrorResponse(rw, req, "Authentication failed: PKCE verifier missing", http.StatusBadRequest)
		return
	}

	// Sessions without a stored redirect_uri use the rebuilt one.
	if stored := session.GetRedirectURL(); stored != "" {
		redirectURL = stored
	}

	tokenResponse, err := t.tokenExchanger.ExchangeCodeForToken(req.Context(), "authorization_code", code, redirectURL, codeVerifier)
	if err != nil {
		t.logger.Errorf("Failed to exchange code for token during callback: %v", err)
		// The code may still be unused at the provider: a replayed callback must
		// re-authenticate.
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Could not exchange code for token", http.StatusInternalServerError)
		return
	}

	if tokenResponse.AccessToken == "" {
		t.logger.Errorf("Token endpoint returned no access token during callback")
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Token endpoint returned no access token", http.StatusInternalServerError)
		return
	}

	if err = t.verifyToken(tokenResponse.IDToken); err != nil {
		t.logger.Errorf("Failed to verify id_token during callback: %v", err)
		t.clearOneTimeAuthState(session, req, rw)
		if errors.Is(err, ErrRateLimitExceeded) {
			// 429, not 500. No Retry-After: the one-time state is gone and the code is
			// redeemed, so a retry of this URL fails. The user must restart the login.
			t.sendErrorResponse(rw, req, "Authentication failed: Too many requests, please retry", http.StatusTooManyRequests)
			return
		}
		t.sendErrorResponse(rw, req, "Authentication failed: Could not verify ID token", http.StatusInternalServerError)
		return
	}

	claims, err := t.extractClaimsFunc(tokenResponse.IDToken)
	if err != nil {
		t.logger.Errorf("Failed to extract claims during callback: %v", err)
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Could not extract claims from token", http.StatusInternalServerError)
		return
	}

	nonceClaim, ok := claims["nonce"].(string)
	if !ok || nonceClaim == "" {
		t.logger.Error("Nonce claim missing in id_token during callback")
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Nonce missing in token", http.StatusBadRequest)
		return
	}

	sessionNonce := session.GetNonce()
	if sessionNonce == "" {
		t.logger.Error("Nonce not found in session during callback")
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Nonce missing in session", http.StatusBadRequest)
		return
	}

	if !constantTimeStringCompare(nonceClaim, sessionNonce) {
		t.logger.Error("Nonce claim does not match session nonce during callback")
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Nonce mismatch", http.StatusBadRequest)
		return
	}

	userIdentifier, _ := claimScalarString(claims[t.userIdentifierClaim])
	if userIdentifier == "" {
		// OIDC requires "sub", so it is the fallback.
		if t.userIdentifierClaim != "sub" {
			userIdentifier, _ = claimScalarString(claims["sub"])
		}
		if userIdentifier == "" {
			t.logger.Errorf("User identifier claim '%s' missing or empty in token during callback", t.userIdentifierClaim)
			t.clearOneTimeAuthState(session, req, rw)
			t.sendErrorResponse(rw, req, "Authentication failed: User identifier missing in token", http.StatusInternalServerError)
			return
		}
		t.logger.Debugf("Configured claim '%s' not found, using 'sub' claim as fallback", t.userIdentifierClaim)
	}

	// An email the IdP flags as unverified must not satisfy an email or domain allowlist.
	if !emailIdentityPermitted(userIdentifier, claims) {
		t.logger.Errorf("User email not verified during callback, rejecting email-based authorization: %s", userIdentifier)
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: Email not verified", http.StatusForbidden)
		return
	}

	if !t.isAllowedUser(userIdentifier) {
		t.logger.Errorf("User not authorized during callback: %s", userIdentifier)
		t.clearOneTimeAuthState(session, req, rw)
		t.sendErrorResponse(rw, req, "Authentication failed: User not authorized", http.StatusForbidden)
		return
	}

	if err := session.SetAuthenticated(true); err != nil {
		t.logger.Errorf("Failed to set authenticated state and regenerate session ID: %v", err)
		t.sendErrorResponse(rw, req, "Failed to update session", http.StatusInternalServerError)
		return
	}
	if err := t.startLogin(session); err != nil {
		t.logger.Errorf("Failed to create login id: %v", err)
		t.sendErrorResponse(rw, req, "Failed to update session", http.StatusInternalServerError)
		return
	}
	session.SetUserIdentifier(userIdentifier)
	session.SetIDToken(tokenResponse.IDToken)
	session.SetAccessToken(tokenResponse.AccessToken)
	session.SetAccessTokenExpiresAt(tokenResponse.AccessToken, accessTokenExpiry(tokenResponse, time.Now()))
	session.SetRefreshToken(tokenResponse.RefreshToken)

	session.SetCSRF("")
	session.SetNonce("")
	session.SetCodeVerifier("")

	session.ResetRedirectCount()

	redirectPath := "/"
	if incomingPath := session.GetIncomingPath(); incomingPath != "" && incomingPath != t.redirURLPath {
		// The stored path came from the request target (//evil.com, /\evil.com):
		// normalizeLogoutPath forces it host-relative.
		redirectPath = normalizeLogoutPath(incomingPath)
	}
	session.SetIncomingPath("")

	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("Failed to save session after callback: %v", err)
		t.sendErrorResponse(rw, req, "Failed to save session after callback", http.StatusInternalServerError)
		return
	}

	t.logger.Debugf("Callback successful, redirecting to %s", redirectPath)
	// no-store: the post-login redirect must not be cached and replayed.
	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, req, redirectPath, http.StatusFound)
}

// handleExpiredToken clears the session and starts a new login.
func (t *TraefikOidc) handleExpiredToken(rw http.ResponseWriter, req *http.Request, session *SessionData, redirectURL string) {
	t.logger.Debug("Handling expired token: Clearing session and initiating re-authentication.")
	_ = session.SetAuthenticated(false) // Safe to ignore: clearing authentication on expired token
	session.SetIDToken("")
	session.SetAccessToken("")
	session.SetRefreshToken("")
	session.SetUserIdentifier("")
	session.SetCSRF("")
	session.SetNonce("")
	session.SetCodeVerifier("")
	// Reset so this path cannot run into the redirect limit.
	session.ResetRedirectCount()

	if err := session.Save(req, rw); err != nil {
		t.logger.Errorf("Failed to save cleared session during expired token handling: %v", err)
	}

	t.defaultInitiateAuthentication(rw, req, session, redirectURL)
}

// isAjaxRequest reports whether the request gets 401 instead of a redirect.
func (t *TraefikOidc) isAjaxRequest(req *http.Request) bool {
	xhr := req.Header.Get("X-Requested-With")
	contentType := req.Header.Get("Content-Type")
	accept := req.Header.Get("Accept")

	return xhr == "XMLHttpRequest" ||
		strings.Contains(contentType, "application/json") ||
		strings.Contains(accept, "application/json")
}

// isNonNavigationRequest reports a browser sub-resource request, which must not
// start an OIDC redirect: parallel loads would overwrite each other's CSRF and nonce
// and break the callback. Sec-Fetch-Mode decides; without it, an Accept that lacks
// text/html. An empty or */* Accept counts as navigation.
func (t *TraefikOidc) isNonNavigationRequest(req *http.Request) bool {
	if mode := req.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode != "navigate"
	}
	accept := req.Header.Get("Accept")
	if accept == "" || accept == "*/*" {
		return false
	}
	return !strings.Contains(accept, "text/html")
}

// isRefreshTokenExpired guesses from the issued_at time whether the refresh token
// is older than maxRefreshTokenAge (<=0 disables; IdPs send no lifetime). It stops
// many polling requests from hitting the IdP with a dead token.
func (t *TraefikOidc) isRefreshTokenExpired(session *SessionData) bool {
	if t == nil || session == nil {
		return false
	}
	if t.maxRefreshTokenAge <= 0 {
		return false
	}

	issuedAt := session.GetRefreshTokenIssuedAt()
	if issuedAt.IsZero() {
		// No timestamp: try the refresh and let the IdP decide.
		return false
	}

	return time.Since(issuedAt) > t.maxRefreshTokenAge
}
