package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// newUUIDv4 returns a random RFC 4122 v4 UUID, without google/uuid to stay
// stdlib-only.
func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("could not generate UUID: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// generateNonce returns a random 43-character base64url nonce.
func generateNonce() (string, error) {
	nonceBytes := make([]byte, 32)
	_, err := rand.Read(nonceBytes)
	if err != nil {
		return "", fmt.Errorf("could not generate nonce: %w", err)
	}
	return base64.URLEncoding.EncodeToString(nonceBytes), nil
}

// generateCodeVerifier returns a 43-character PKCE verifier (RFC 7636).
func generateCodeVerifier() (string, error) {
	verifierBytes := make([]byte, 32)
	_, err := rand.Read(verifierBytes)
	if err != nil {
		return "", fmt.Errorf("could not generate code verifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(verifierBytes), nil
}

// deriveCodeChallenge returns the S256 challenge of codeVerifier.
func deriveCodeChallenge(codeVerifier string) string {
	hasher := sha256.New()
	hasher.Write([]byte(codeVerifier))
	hash := hasher.Sum(nil)

	return base64.RawURLEncoding.EncodeToString(hash)
}

// TokenResponse is an OAuth 2.0 / OIDC token response.
type TokenResponse struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
}

// jwtExpiry returns the exp claim of a JWT (unix seconds), or 0 when token is
// not a JWT or carries no numeric exp.
func jwtExpiry(token string) int64 {
	parsed, err := parseJWT(token)
	if err != nil {
		return 0
	}
	exp, ok := parsed.Claims["exp"].(float64)
	if !ok {
		return 0
	}
	return int64(exp)
}

// accessTokenExpiry returns when the access token in a token response expires
// (unix seconds): from the response's expires_in when the IdP sent one,
// otherwise from the token's own exp claim. It returns 0 when neither is known
// (an opaque token without expires_in).
func accessTokenExpiry(tr *TokenResponse, now time.Time) int64 {
	if tr == nil {
		return 0
	}
	if tr.ExpiresIn > 0 {
		return now.Unix() + int64(tr.ExpiresIn)
	}
	return jwtExpiry(tr.AccessToken)
}

// exchangeTokens runs an authorization_code or refresh_token grant.
// codeOrToken is the code or refresh token; codeVerifier may be empty.
func (t *TraefikOidc) exchangeTokens(ctx context.Context, grantType string, codeOrToken string, redirectURL string, codeVerifier string) (*TokenResponse, error) {
	data := url.Values{
		"grant_type": {grantType},
	}
	// Snapshot the credentials: DCR rewrites them at runtime.
	clientID, clientSecret, clientAuthMethod, _, clientAssertion := t.clientCredentials()
	// client_id is sent in the body for every method except client_secret_basic,
	// where it is carried in the Authorization header per RFC 6749 §2.3.1.
	if clientAuthMethod != "client_secret_basic" || clientAssertion != nil {
		data.Set("client_id", clientID)
	}

	if grantType == "authorization_code" {
		data.Set("code", codeOrToken)
		data.Set("redirect_uri", redirectURL)

		if codeVerifier != "" {
			data.Set("code_verifier", codeVerifier)
		}
	} else if grantType == "refresh_token" {
		data.Set("refresh_token", codeOrToken)
	}

	// RFC 8707 §2.2: repeat the resource so refreshed tokens keep the audience.
	if t.resource != "" {
		data.Set("resource", t.resource)
	}

	client := t.tokenHTTPClient
	if client == nil {
		jar, _ := cookiejar.New(nil) // Safe to ignore: cookiejar creation with nil options rarely fails
		pooledClient := CreateTokenHTTPClient()
		client = &http.Client{
			Transport: pooledClient.Transport,
			Timeout:   pooledClient.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 50 {
					return fmt.Errorf("stopped after 50 redirects")
				}
				return nil
			},
			Jar: jar,
		}
		client = t.guardRedirects(client)
	}

	// tokenURL is also the private_key_jwt audience (RFC 7523 §3).
	t.metadataMu.RLock()
	tokenURL := t.tokenURL
	t.metadataMu.RUnlock()

	useBasicAuth := false
	if clientAssertion != nil {
		assertion, err := clientAssertion.Sign(tokenURL, clientID)
		if err != nil {
			return nil, fmt.Errorf("failed to sign client assertion: %w", err)
		}
		data.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		data.Set("client_assertion", assertion)
	} else if clientAuthMethod == "client_secret_basic" {
		useBasicAuth = true
	} else {
		data.Set("client_secret", clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(data.Encode())) //nolint:gosec // tokenURL is the operator-trusted discovery endpoint (metadataMu)
	if err != nil {
		return nil, fmt.Errorf("failed to create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if useBasicAuth {
		setOAuthBasicAuth(req, clientID, clientSecret)
	}

	resp, err := client.Do(req) //nolint:gosec // req above targets the trusted tokenURL
	if err != nil {
		return nil, fmt.Errorf("failed to exchange tokens: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body) // Safe to ignore: draining response body on defer
		_ = resp.Body.Close()                 // Safe to ignore: closing body on defer
	}()

	if resp.StatusCode != http.StatusOK {
		limitReader := io.LimitReader(resp.Body, 1024*10)
		bodyBytes, _ := io.ReadAll(limitReader) // Safe to ignore: reading error body for diagnostics
		// Return *HTTPError so the retry executor retries 5xx and 429.
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("token endpoint returned status %d: %s", resp.StatusCode, string(bodyBytes)),
		}
	}

	var tokenResponse TokenResponse
	// Bound the body: token responses are a few KB.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResponse); err != nil {
		return nil, fmt.Errorf("failed to decode token response: %w", err)
	}

	// RFC 6749 §5.1 requires access_token; checking here protects every caller.
	if tokenResponse.AccessToken == "" {
		return nil, fmt.Errorf("token endpoint returned 200 without an access_token (RFC 6749 §5.1)")
	}

	return &tokenResponse, nil
}

// redactToken returns a short hash of a token for logs.
func redactToken(token string) string {
	if token == "" {
		return "(empty)"
	}
	sum := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", sum[:4])
}

// getNewTokenWithRefreshToken runs the refresh grant through the resilience
// manager (circuit breaker, retry) when there is one.
func (t *TraefikOidc) getNewTokenWithRefreshToken(refreshToken string) (*TokenResponse, error) {
	ctx := context.Background()

	if t.tokenResilienceManager != nil {
		return t.tokenResilienceManager.ExecuteTokenRefresh(ctx, t, refreshToken)
	}

	tokenResponse, err := t.exchangeTokens(ctx, "refresh_token", refreshToken, "", "")
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token: %w", err)
	}

	t.logger.Debugf("Refresh token response: token_type=%s expires_in=%d access_token=%s",
		tokenResponse.TokenType, tokenResponse.ExpiresIn, redactToken(tokenResponse.AccessToken))
	return tokenResponse, nil
}

// extractClaims decodes the claims without verifying the signature.
func extractClaims(tokenString string) (map[string]interface{}, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid token format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode token payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("failed to unmarshal claims: %w", err)
	}

	return claims, nil
}

// TokenCache caches verified token claims on a UniversalCache.
type TokenCache struct {
	// ns scopes entries to one middleware instance (issuer|client|audience)
	// so a verdict cached by one instance cannot satisfy another.
	ns atomic.Value
	// trust prefixes the keys, see tlsTrustID. Set before the first use.
	trust string
	cache *UniversalCache
}

// SetNamespace sets the verification context that scopes this cache's keys.
func (tc *TokenCache) SetNamespace(ns string) {
	if tc == nil {
		return
	}
	tc.ns.Store(ns)
}

// Namespace returns the scope set by SetNamespace, or "" when none is set.
func (tc *TokenCache) Namespace() string {
	if tc == nil {
		return ""
	}
	ns, _ := tc.ns.Load().(string)
	return ns
}

func (tc *TokenCache) key(token string) string {
	if ns, _ := tc.ns.Load().(string); ns != "" {
		return "t-" + tc.trust + ns + "|" + token
	}
	return "t-" + tc.trust + token
}

// NewTokenCache returns a TokenCache on the global cache.
func NewTokenCache() *TokenCache {
	manager := GetUniversalCacheManager(nil)
	return &TokenCache{
		cache: manager.GetTokenCache(),
	}
}

// Set caches claims for the token.
func (tc *TokenCache) Set(token string, claims map[string]interface{}, expiration time.Duration) {
	token = tc.key(token)
	_ = tc.cache.Set(token, claims, expiration) // Safe to ignore: cache failures are non-critical
}

// Get returns the cached claims of token.
func (tc *TokenCache) Get(token string) (map[string]interface{}, bool) {
	token = tc.key(token)
	value, found := tc.cache.Get(token)
	if !found {
		return nil, false
	}
	claims, ok := value.(map[string]interface{})
	return claims, ok
}

// Delete removes a token.
func (tc *TokenCache) Delete(token string) {
	token = tc.key(token)
	tc.cache.Delete(token)
}

// Cleanup is a no-op: UniversalCache cleans itself.
func (tc *TokenCache) Cleanup() {
}

// Close is a no-op: the cache is managed globally.
func (tc *TokenCache) Close() {
}

// Clear removes all items from the cache
func (tc *TokenCache) Clear() {
	tc.cache.Clear()
}

// exchangeCodeForToken exchanges an authorization code, with PKCE when enabled,
// through the resilience manager when there is one.
func (t *TraefikOidc) exchangeCodeForToken(code string, redirectURL string, codeVerifier string) (*TokenResponse, error) {
	ctx := context.Background()

	effectiveCodeVerifier := ""
	if t.enablePKCE && codeVerifier != "" {
		effectiveCodeVerifier = codeVerifier
	}

	if t.tokenResilienceManager != nil {
		return t.tokenResilienceManager.ExecuteTokenExchange(ctx, t, "authorization_code", code, redirectURL, effectiveCodeVerifier)
	}

	tokenResponse, err := t.exchangeTokens(ctx, "authorization_code", code, redirectURL, effectiveCodeVerifier)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code for token: %w", err)
	}
	return tokenResponse, nil
}

// createStringMap turns a slice into a set.
func createStringMap(keys []string) map[string]struct{} {
	result := make(map[string]struct{})
	for _, key := range keys {
		result[key] = struct{}{}
	}
	return result
}

// handleLogout clears the session, revokes tokens and redirects to the provider's
// end-session endpoint or the post-logout URI.
func (t *TraefikOidc) handleLogout(rw http.ResponseWriter, req *http.Request) {
	t.logger.Debug("Processing logout request")
	// SameSite=Lax cookies travel with a top-level GET from another site, so
	// any page could end the session. A request without the header passes.
	if req.Header.Get("Sec-Fetch-Site") == "cross-site" {
		t.logger.Infof("Refused a cross-site logout request")
		t.sendErrorResponse(rw, req, "Cross-site logout request refused. Open the logout link from this application.", http.StatusForbidden)
		return
	}
	session, err := t.sessionManager.GetSession(req)
	if err != nil {
		t.logger.Errorf("Error getting session: %v", err)
		http.Error(rw, "Session error", http.StatusInternalServerError)
		return
	}

	idToken := session.GetIDToken()
	accessToken := session.GetAccessToken()
	refreshToken := session.GetRefreshToken()
	// Read the trusted origin before Clear: redirect_url was recorded at login and,
	// unlike Host/X-Forwarded-Host, the browser cannot spoof it now.
	trustedOrigin := trustedOriginFromRedirectURL(session.GetRedirectURL())

	// Revoke before Clear (which wipes login id and user), so copied tokens stop
	// working.
	t.recordLogout(session, []string{accessToken, idToken, refreshToken})

	if err := session.Clear(req, rw); err != nil {
		t.logger.Errorf("Error clearing session: %v", err)
		http.Error(rw, "Session error", http.StatusInternalServerError)
		return
	}

	// Also revoke at the provider: a captured refresh token stays valid at the IdP.
	// Each call is bounded by revocationRequestTimeout. No revocation endpoint is
	// normal and silent.
	if accessToken != "" {
		if err := t.RevokeTokenWithProvider(accessToken, "access_token"); err != nil && !errors.Is(err, ErrRevocationEndpointNotConfigured) {
			t.logger.Errorf("Provider-side revocation failed for access_token: %v", err)
		}
	}
	if refreshToken != "" {
		if err := t.RevokeTokenWithProvider(refreshToken, "refresh_token"); err != nil && !errors.Is(err, ErrRevocationEndpointNotConfigured) {
			t.logger.Errorf("Provider-side revocation failed for refresh_token: %v", err)
		}
	}

	postLogoutRedirectURI := t.postLogoutRedirectURI
	// Never build a redirect from the request host (X-Forwarded-Host is
	// client-controlled: open redirect). The browser gets a relative path or the
	// configured absolute URL; the IdP gets post_logout_redirect_uri on trustedOrigin,
	// or none without one.
	localRedirect := "/"
	switch {
	case strings.HasPrefix(postLogoutRedirectURI, "http"):
		// A configured absolute URL is trusted.
		localRedirect = postLogoutRedirectURI
	case postLogoutRedirectURI == "":
		postLogoutRedirectURI = "" // no trusted origin below leaves it empty
		if trustedOrigin != "" {
			postLogoutRedirectURI = trustedOrigin + "/"
		}
	default:
		// A relative path is used as is here and on trustedOrigin for the IdP.
		localRedirect = normalizeLogoutPath(postLogoutRedirectURI)
		postLogoutRedirectURI = ""
		if trustedOrigin != "" {
			postLogoutRedirectURI = trustedOrigin + localRedirect
		}
	}

	t.metadataMu.RLock()
	endSessionURL := t.endSessionURL
	t.metadataMu.RUnlock()

	if endSessionURL != "" && idToken != "" {
		logoutURL, err := BuildLogoutURL(endSessionURL, idToken, postLogoutRedirectURI)
		if err != nil {
			t.logger.Errorf("Failed to build logout URL: %v", err)
			http.Error(rw, "Logout error", http.StatusInternalServerError)
			return
		}
		// A cached 302 would replay the logout.
		rw.Header().Set("Cache-Control", "no-store")
		http.Redirect(rw, req, logoutURL, http.StatusFound)
		return
	}

	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, req, localRedirect, http.StatusFound)
}

// trustedOriginFromRedirectURL returns scheme://host of the redirect_uri recorded
// at login, which the IdP accepted, or "" if it is not an absolute http(s) URL.
func trustedOriginFromRedirectURL(redirectURL string) string {
	if redirectURL == "" {
		return ""
	}
	u, err := url.Parse(redirectURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// BuildLogoutURL builds the end-session URL with id_token_hint and
// post_logout_redirect_uri.
func BuildLogoutURL(endSessionURL, idToken, postLogoutRedirectURI string) (string, error) {
	u, err := url.Parse(endSessionURL)
	if err != nil {
		return "", fmt.Errorf("failed to parse end session URL: %w", err)
	}

	q := u.Query()
	q.Set("id_token_hint", idToken)
	if postLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// setOAuthBasicAuth form-urlencodes id and secret before Basic encoding (RFC 6749
// §2.3.1), which Request.SetBasicAuth does not.
func setOAuthBasicAuth(req *http.Request, clientID, clientSecret string) {
	user := url.QueryEscape(clientID)
	pass := url.QueryEscape(clientSecret)
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	req.Header.Set("Authorization", "Basic "+auth)
}

// deduplicateScopes removes duplicates, keeping order.
func deduplicateScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{})
	result := []string{}
	for _, scope := range scopes {
		if _, ok := seen[scope]; !ok {
			seen[scope] = struct{}{}
			result = append(result, scope)
		}
	}
	return result
}
