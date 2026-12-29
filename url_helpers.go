// Package traefikoidc: URL building and validation.
package traefikoidc

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrDiscoveredEndpointSchemeDowngrade is wrapped when an https provider
// advertises an http endpoint.
var ErrDiscoveredEndpointSchemeDowngrade = errors.New("discovered endpoint uses plaintext http while the provider is https; refusing scheme downgrade")

// lookalikes are runes that some upstreams fold to ".", "/", "\\", "%" or ";".
const lookalikes = "\u2024\u2025\u2026\u2044\u2215\u2216\ufe19\ufe30\ufe52\uff05\uff0e\uff0f\uff1b\uff3c"

// ambiguousPath reports whether an upstream can resolve u to another resource
// than the one matched here: servlet containers drop ";param" before they
// resolve dot segments, others treat "\" as a separator, decode a second time,
// keep "%2F" inside one segment, trim spaces, cut at a control byte or
// normalize Unicode. Such a path must never skip authentication.
func ambiguousPath(u *url.URL) bool {
	if strings.ContainsAny(u.Path, `\%`) || strings.Contains(strings.ToLower(u.RawPath), "%2f") {
		return true
	}
	if !utf8.ValidString(u.Path) || strings.ContainsAny(u.Path, lookalikes) || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return true
	}
	for _, segment := range strings.Split(u.Path, "/") {
		name, _, hasParam := strings.Cut(segment, ";")
		dotsOnly := strings.Contains(name, ".") && strings.TrimSpace(strings.ReplaceAll(name, ".", "")) == ""
		if dotsOnly || (hasParam && name == "") {
			return true
		}
	}
	return false
}

// determineExcludedURL reports whether the request path skips authentication.
func (t *TraefikOidc) determineExcludedURL(currentRequest string) bool {
	for excludedURL := range t.excludedURLs {
		if pathExcluded(currentRequest, excludedURL) {
			t.logger.Debugf("URL is excluded - got %s / excluded hit: %s", currentRequest, excludedURL)
			return true
		}
	}
	return false
}

// pathExcluded reports whether an excluded prefix covers requestPath at a
// boundary: exact, sub-path or file extension ("/favicon.ico"), never a sibling
// such as "/publicsecret".
func pathExcluded(requestPath, excluded string) bool {
	// Clean dot segments: Go keeps ".." in req.URL.Path, so "/public/../admin" would
	// otherwise match "/public".
	directory := strings.HasSuffix(requestPath, "/")
	requestPath = path.Clean(requestPath)
	if requestPath == "." {
		requestPath = ""
	}
	excluded = strings.TrimRight(excluded, "/")
	if excluded == "" {
		// A "/" (root) exclusion only matches the root path, not everything.
		return requestPath == "" || requestPath == "/"
	}
	if requestPath == excluded {
		return true
	}
	if !strings.HasPrefix(requestPath, excluded) {
		return false
	}
	switch requestPath[len(excluded)] {
	case '/':
		return true
	case '.':
		return !directory && !strings.Contains(requestPath[len(excluded):], "/")
	default:
		return false
	}
}

// buildAuthURL builds the authorization request URL, with Google and Azure
// specifics.
func (t *TraefikOidc) buildAuthURL(redirectURL, state, nonce, codeChallenge string) string {
	// DCR rewrites clientID at runtime.
	clientID, _, _, _, _ := t.clientCredentials()
	params := url.Values{}
	params.Set("client_id", clientID)
	params.Set("response_type", "code")
	params.Set("redirect_uri", redirectURL)
	params.Set("state", state)
	params.Set("nonce", nonce)

	// Non-standard audience parameter for custom API audiences (Auth0). Keyed on
	// explicitAudience, see TraefikOidc.explicitAudience.
	if t.explicitAudience != "" && t.explicitAudience != clientID {
		params.Set("audience", t.explicitAudience)
		t.logger.Debugf("Adding audience parameter to authorize URL: %s", t.explicitAudience)
	}

	// RFC 8707 resource; set before extraAuthParams so those cannot override it.
	if t.resource != "" {
		params.Set("resource", t.resource)
		t.logger.Debugf("Adding resource parameter to authorize URL: %s", t.resource)
	}

	if t.enablePKCE && codeChallenge != "" {
		params.Set("code_challenge", codeChallenge)
		params.Set("code_challenge_method", "S256")
	}

	scopes := make([]string, len(t.scopes))
	copy(scopes, t.scopes)

	t.metadataMu.RLock()
	scopesSupported := t.scopesSupported
	t.metadataMu.RUnlock()

	if t.scopeFilter != nil && len(scopesSupported) > 0 {
		scopes = t.scopeFilter.FilterSupportedScopes(scopes, scopesSupported, t.providerURL)
		t.logger.Debugf("TraefikOidc.buildAuthURL: After discovery filtering: %v", scopes)
	}

	if t.isGoogleProvider() {
		// Google: Remove offline_access if present, add access_type=offline
		filteredScopes := make([]string, 0, len(scopes))
		for _, scope := range scopes {
			if scope != "offline_access" {
				filteredScopes = append(filteredScopes, scope)
			}
		}
		scopes = filteredScopes

		params.Set("access_type", "offline")
		t.logger.Debug("Google OIDC provider detected, added access_type=offline for refresh tokens")

		params.Set("prompt", "consent")
		t.logger.Debug("Google OIDC provider detected, added prompt=consent to ensure refresh tokens")
	} else if t.isAzureProvider() {
		params.Set("response_mode", "query")
		t.logger.Debug("Azure AD provider detected, added response_mode=query")

		hasOfflineAccess := false

		for _, scope := range scopes {
			if scope == "offline_access" {
				hasOfflineAccess = true
				break
			}
		}

		if !t.overrideScopes || (t.overrideScopes && len(t.scopes) == 0) {
			if !hasOfflineAccess {
				scopes = append(scopes, "offline_access")
				t.logger.Debugf("Azure AD provider: Added offline_access scope (overrideScopes: %t, user scopes count: %d)", t.overrideScopes, len(t.scopes))
			}
		} else {
			t.logger.Debugf("Azure AD provider: User is overriding scopes (count: %d), offline_access not automatically added.", len(t.scopes))
		}
	} else {
		if !t.overrideScopes || (t.overrideScopes && len(t.scopes) == 0) {
			hasOfflineAccess := false
			for _, scope := range scopes {
				if scope == "offline_access" {
					hasOfflineAccess = true
					break
				}
			}
			if !hasOfflineAccess {
				scopes = append(scopes, "offline_access")
				t.logger.Debugf("Standard provider: Added offline_access scope (overrideScopes: %t, user scopes count: %d)", t.overrideScopes, len(t.scopes))
			}
		} else {
			t.logger.Debugf("Standard provider: User is overriding scopes (count: %d), offline_access not automatically added.", len(t.scopes))
		}
	}

	t.metadataMu.RLock()
	scopesSupported = t.scopesSupported
	t.metadataMu.RUnlock()

	if t.scopeFilter != nil && len(scopesSupported) > 0 {
		scopes = t.scopeFilter.FilterSupportedScopes(scopes, scopesSupported, t.providerURL)
		t.logger.Debugf("TraefikOidc.buildAuthURL: After final filtering: %v", scopes)

		// An authorization request needs openid, which the scope filter can drop when
		// scopes_supported omits it. Without scopes_supported, an operator override
		// stands.
		scopes = t.scopeFilter.EnsureOpenIDScope(scopes)
	}

	if len(scopes) > 0 {
		finalScopeString := strings.Join(scopes, " ")
		params.Set("scope", finalScopeString)
		t.logger.Debugf("TraefikOidc.buildAuthURL: Final scope string being sent to OIDC provider: %s", finalScopeString)
	}

	// extraAuthParams cannot override parameters the plugin sets.
	for key, value := range t.extraAuthParams {
		if params.Get(key) == "" {
			params.Set(key, value)
			t.logger.Debugf("TraefikOidc.buildAuthURL: Added extra auth param %s", key)
		} else {
			t.logger.Debugf("TraefikOidc.buildAuthURL: Skipped extra auth param %s (already set by plugin)", key)
		}
	}

	t.metadataMu.RLock()
	authURL := t.authURL
	t.metadataMu.RUnlock()

	return t.buildURLWithParams(authURL, params)
}

// preserveBaseQuery adds the query of the discovered endpoint to params without
// overriding them; some IdPs put client_id there.
func (t *TraefikOidc) preserveBaseQuery(u *url.URL, params url.Values) {
	for k, vs := range u.Query() {
		if params.Get(k) == "" {
			for _, v := range vs {
				params.Add(k, v)
			}
		}
	}
}

// buildURLWithParams resolves baseURL, validates it and appends params.
func (t *TraefikOidc) buildURLWithParams(baseURL string, params url.Values) string {
	if baseURL != "" {
		if strings.HasPrefix(baseURL, "http://") || strings.HasPrefix(baseURL, "https://") {
			if err := t.validateURL(baseURL); err != nil {
				t.logger.Errorf("URL validation failed for %s: %v", baseURL, err)
				return ""
			}
		}
	}

	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		t.metadataMu.RLock()
		issuerURL := t.issuerURL
		t.metadataMu.RUnlock()

		issuerURLParsed, err := url.Parse(issuerURL)
		if err != nil {
			t.logger.Errorf("Could not parse issuerURL: %s. Error: %v", issuerURL, err)
			return ""
		}

		baseURLParsed, err := url.Parse(baseURL)
		if err != nil {
			t.logger.Errorf("Could not parse baseURL: %s. Error: %v", baseURL, err)
			return ""
		}

		resolvedURL := issuerURLParsed.ResolveReference(baseURLParsed)

		if err := t.validateURL(resolvedURL.String()); err != nil {
			t.logger.Errorf("Resolved URL validation failed for %s: %v", resolvedURL.String(), err)
			return ""
		}

		t.preserveBaseQuery(resolvedURL, params)
		resolvedURL.RawQuery = params.Encode()
		return resolvedURL.String()
	}

	u, err := url.Parse(baseURL)
	if err != nil {
		t.logger.Errorf("Could not parse absolute baseURL: %s. Error: %v", baseURL, err)
		return ""
	}

	if err := t.validateParsedURL(u); err != nil {
		t.logger.Errorf("Parsed URL validation failed for %s: %v", baseURL, err)
		return ""
	}

	t.preserveBaseQuery(u, params)
	u.RawQuery = params.Encode()
	return u.String()
}

// validateURL checks a URL against SSRF rules.
func (t *TraefikOidc) validateURL(urlStr string) error {
	if urlStr == "" {
		return fmt.Errorf("empty URL")
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return fmt.Errorf("invalid URL format: %w", err)
	}

	return t.validateParsedURL(u)
}

// validateParsedURL checks scheme and host of a URL.
func (t *TraefikOidc) validateParsedURL(u *url.URL) error {
	allowedSchemes := map[string]bool{
		"https": true,
		"http":  true,
	}

	if !allowedSchemes[u.Scheme] {
		return fmt.Errorf("disallowed URL scheme: %s", u.Scheme)
	}

	if u.Scheme == "http" {
		t.logger.Debugf("Warning: Using HTTP scheme for URL: %s", u.String())
	}

	if u.Host == "" {
		return fmt.Errorf("missing host in URL")
	}

	if err := t.validateHost(u.Host); err != nil {
		return fmt.Errorf("invalid host: %w", err)
	}

	if strings.Contains(u.Path, "..") {
		return fmt.Errorf("path traversal detected in URL path")
	}

	return nil
}

// validateDiscoveredEndpoint checks a discovery endpoint before any request to
// it, as a bad document is an SSRF vector (cloud metadata). Empty is allowed.
// Link-local, multicast and unspecified are always rejected; private unless
// allowPrivateIPAddresses; loopback unless allowLoopback, which is set only for a
// loopback providerURL.
func (t *TraefikOidc) validateDiscoveredEndpoint(urlStr string, allowLoopback bool) error {
	if urlStr == "" {
		return nil
	}
	u, err := url.Parse(urlStr)
	if err != nil {
		return fmt.Errorf("invalid URL format: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("disallowed URL scheme: %q", u.Scheme)
	}
	// An https provider must not hand out http endpoints: secrets would go in
	// plaintext.
	if u.Scheme == "http" && t.providerUsesHTTPS() {
		return ErrDiscoveredEndpointSchemeDowngrade
	}
	if u.Host == "" {
		return fmt.Errorf("missing host in URL")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		switch {
		case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified():
			return fmt.Errorf("endpoint host is a blocked address: %s", ip)
		case ip.IsLoopback() && !allowLoopback:
			return fmt.Errorf("endpoint host is a loopback address: %s", ip)
		case ip.IsPrivate() && !t.allowPrivateIPAddresses:
			return fmt.Errorf("endpoint host is a private address: %s", ip)
		}
	} else if err := t.validateHost(u.Hostname()); err != nil && !(allowLoopback && isLoopbackHost(u.Hostname())) {
		// Hostnames skip the IP checks; validateHost catches localhost (unless
		// allowLoopback) and metadata names.
		return fmt.Errorf("discovered endpoint host is not allowed: %w", err)
	}
	if strings.Contains(u.Path, "..") {
		return fmt.Errorf("path traversal detected in URL path")
	}
	return nil
}

// providerUsesHTTPS reports an https providerURL.
func (t *TraefikOidc) providerUsesHTTPS() bool {
	t.metadataMu.RLock()
	defer t.metadataMu.RUnlock()
	return t.providerURL != "" && strings.HasPrefix(strings.ToLower(t.providerURL), "https://")
}

// sameHost reports whether two URLs share host and port, ignoring case.
func sameHost(a, b string) bool {
	ua, erra := url.Parse(a)
	ub, errb := url.Parse(b)
	if erra != nil || errb != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	return strings.EqualFold(ua.Host, ub.Host)
}

// canonicalHost drops the root dot ("localhost.") and IPv6 zone so blocklists see
// one spelling.
func canonicalHost(host string) string {
	if i := strings.IndexByte(host, '%'); i > 0 && net.ParseIP(host[:i]) != nil {
		host = host[:i]
	}
	return strings.TrimRight(host, ".")
}

// validateHost rejects loopback, private (unless allowPrivateIPAddresses),
// link-local, multicast and metadata hosts.
func (t *TraefikOidc) validateHost(host string) error {
	hostname := canonicalHost(host)
	if net.ParseIP(hostname) == nil && strings.Contains(hostname, ":") {
		var err error
		hostname, _, err = net.SplitHostPort(hostname)
		if err != nil {
			return fmt.Errorf("invalid host format: %w", err)
		}
		hostname = canonicalHost(hostname)
	}

	ip := net.ParseIP(hostname)
	if ip != nil {
		// Loopback is allowed only for a loopback providerURL.
		if ip.IsLoopback() && !t.allowLoopbackHosts {
			return fmt.Errorf("access to loopback/link-local IP addresses is not allowed: %s", ip.String())
		}

		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return fmt.Errorf("access to loopback/link-local IP addresses is not allowed: %s", ip.String())
		}

		if !t.allowPrivateIPAddresses && ip.IsPrivate() {
			return fmt.Errorf("access to private/internal IP addresses is not allowed: %s", ip.String())
		}

		if ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("access to unspecified or multicast IP addresses is not allowed: %s", ip.String())
		}
	}

	// Hostnames have no IP check behind them, so these are always blocked.
	alwaysDangerousHosts := map[string]bool{
		"0.0.0.0":                  true,
		"169.254.169.254":          true,
		"metadata.google.internal": true,
	}

	if alwaysDangerousHosts[strings.ToLower(hostname)] {
		return fmt.Errorf("access to dangerous hostname is not allowed: %s", hostname)
	}

	if !t.allowLoopbackHosts && isLoopbackHost(hostname) {
		return fmt.Errorf("access to dangerous hostname is not allowed: %s", hostname)
	}

	return nil
}

// redactCallbackURL hides the single-use code and state before logging. Malformed
// URLs come back unchanged.
func redactCallbackURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	for _, k := range []string{"code", "state"} {
		if q.Get(k) != "" {
			q.Set(k, "[REDACTED]")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}
