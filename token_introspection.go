// Package traefikoidc provides OIDC authentication middleware for Traefik.
// This file implements RFC 7662 introspection for opaque tokens.
package traefikoidc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IntrospectionResponse is an RFC 7662 introspection response.
type IntrospectionResponse struct {
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Username  string `json:"username,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	// TokenUse and Typ are provider extensions that name the token kind, for
	// example Cognito "token_use" and Keycloak "typ".
	TokenUse string `json:"token_use,omitempty"`
	Typ      string `json:"typ,omitempty"`
	Sub      string `json:"sub,omitempty"`
	// Sid is not in RFC 7662, but some providers return it; it lets a sid-only
	// (front-channel) logout revoke an opaque token.
	Sid string `json:"sid,omitempty"`
	// Aud is a string or an array (RFC 7662); verifyAudience handles both.
	Aud    interface{} `json:"aud,omitempty"`
	Iss    string      `json:"iss,omitempty"`
	Jti    string      `json:"jti,omitempty"`
	Exp    int64       `json:"exp,omitempty"`
	Iat    int64       `json:"iat,omitempty"`
	Nbf    int64       `json:"nbf,omitempty"`
	Active bool        `json:"active"`
}

// otherTokenKind reports whether the provider marks the token as not an access
// token. Unknown values pass, because providers differ.
func (r *IntrospectionResponse) otherTokenKind() bool {
	for _, kind := range []string{r.TokenUse, r.Typ} {
		switch lowerASCII(kind) {
		case "id", "id_token", "refresh", "refresh_token", "offline", "logout", "logout+jwt":
			return true
		}
	}
	return false
}

// introspectToken introspects a token at the provider. Only active results are
// cached. A non-200 status returns an unwrapped *HTTPError.
func (t *TraefikOidc) introspectToken(token string) (*IntrospectionResponse, error) {
	if t.introspectionCache != nil {
		if cached, found := t.introspectionCache.Get(t.introspectionKey(token)); found {
			if response, ok := cached.(*IntrospectionResponse); ok {
				t.logger.Debugf("Using cached introspection result for token")
				return response, nil
			}
		}
	}

	t.metadataMu.RLock()
	introspectionURL := t.introspectionURL
	t.metadataMu.RUnlock()

	if introspectionURL == "" {
		return nil, fmt.Errorf("introspection endpoint not available from provider")
	}

	data := url.Values{}
	data.Set("token", token)
	data.Set("token_type_hint", "access_token") // Hint that it's an access token

	req, err := http.NewRequestWithContext(context.Background(), "POST", introspectionURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create introspection request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	// RFC 7662 §2.1 requires client authentication. clientCredentials snapshots it
	// because DCR rewrites it.
	clientID, clientSecret, _, _, _ := t.clientCredentials()
	// Authenticate like the token and revocation endpoints (form-urlencode each
	// credential, RFC 6749 §2.3.1), so all three send the same bytes.
	setOAuthBasicAuth(req, clientID, clientSecret)

	var resp *http.Response
	if t.errorRecoveryManager != nil {
		t.metadataMu.RLock()
		serviceName := fmt.Sprintf("token-introspection-%s", t.issuerURL)
		t.metadataMu.RUnlock()

		err = t.errorRecoveryManager.ExecuteWithRecovery(context.Background(), serviceName, func() error {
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
		return nil, fmt.Errorf("introspection request failed: %w", err)
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			_, _ = io.Copy(io.Discard, resp.Body) // Safe to ignore: draining body on defer
			_ = resp.Body.Close()                 // Safe to ignore: closing body on defer
		}
	}()

	// Return a typed *HTTPError: callers treat any non-200 as an outage, not as a
	// verdict on the token.
	if resp.StatusCode != http.StatusOK {
		limitReader := io.LimitReader(resp.Body, 1024*10)
		body, _ := io.ReadAll(limitReader) // Safe to ignore: reading error body for diagnostics
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("introspection endpoint returned status %d: %s", resp.StatusCode, string(body)),
		}
	}

	var introspectionResp IntrospectionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&introspectionResp); err != nil {
		return nil, fmt.Errorf("failed to decode introspection response: %w", err)
	}

	// Cache only active results: a negative entry would keep rejecting a re-issued
	// token with the same string.
	if t.introspectionCache != nil && introspectionResp.Active {
		// Cache for a short duration or until token expiry (whichever is shorter)
		cacheDuration := 5 * time.Minute
		// With required introspection, cap the cache so provider revocation takes
		// effect quickly.
		if t.requireTokenIntrospection && cacheDuration > 30*time.Second {
			cacheDuration = 30 * time.Second
		}
		if introspectionResp.Exp > 0 {
			expTime := time.Unix(introspectionResp.Exp, 0)
			untilExp := time.Until(expTime)
			if untilExp > 0 && untilExp < cacheDuration {
				cacheDuration = untilExp
			}
		}
		t.introspectionCache.Set(t.introspectionKey(token), &introspectionResp, cacheDuration)
		t.logger.Debugf("Cached introspection result for %v", cacheDuration)
	}

	return &introspectionResp, nil
}

// validateOpaqueToken validates an opaque access token by introspection (active,
// token type, expiry, nbf, audience). Without an introspection endpoint it
// returns nil unless introspection is required, so ID token validation decides.
func (t *TraefikOidc) validateOpaqueToken(token string) error {
	// clientCredentials snapshots audience and clientID because DCR rewrites them.
	clientID, _, _, audience, _ := t.clientCredentials()
	if !t.allowOpaqueTokens {
		return fmt.Errorf("opaque tokens are not enabled (set allowOpaqueTokens to true)")
	}

	t.metadataMu.RLock()
	introspectionURL := t.introspectionURL
	t.metadataMu.RUnlock()

	if introspectionURL == "" {
		if t.requireTokenIntrospection {
			return fmt.Errorf("token introspection required but endpoint not available")
		}
		t.logger.Debugf("Introspection endpoint not available, will rely on ID token validation")
		return nil
	}

	resp, err := t.introspectToken(token)
	if err != nil {
		// Return the *HTTPError unwrapped. validateStandardTokensRS type-asserts it:
		// errors.As panics under Yaegi v0.16.1 for an interpreted target type, and a
		// wrapped interpreted error cannot be unwrapped there either.
		if httpErr, ok := err.(*HTTPError); ok {
			return httpErr
		}
		return fmt.Errorf("token introspection failed: %w", err)
	}

	if !resp.Active {
		return fmt.Errorf("token is not active (revoked or expired)")
	}

	// An opaque token has no header, so token_type is the only way to tell a refresh
	// token. RFC 6749 spells the access type "Bearer"; providers may omit it, so
	// reject only a definite non-access value.
	if resp.TokenType != "" && resp.TokenType != "access_token" && resp.TokenType != "Bearer" {
		return fmt.Errorf("token type %q is not a bearer access token", resp.TokenType)
	}
	if resp.otherTokenKind() {
		return fmt.Errorf("token_use %q, typ %q: not an access token", resp.TokenUse, resp.Typ)
	}

	if resp.Exp > 0 {
		expTime := time.Unix(resp.Exp, 0)
		if time.Now().After(expTime) {
			return fmt.Errorf("token has expired")
		}
	}

	if resp.Nbf > 0 {
		nbfTime := time.Unix(resp.Nbf, 0)
		if time.Now().Before(nbfTime) {
			return fmt.Errorf("token not yet valid (nbf)")
		}
	}

	// A distinct API audience (audience != clientID) must be present and match, so a
	// token for another audience cannot pass.
	if audience != "" && audience != clientID {
		if resp.Aud == nil {
			return fmt.Errorf("invalid audience: expected %s, introspection response has no audience", audience)
		}
		if err := verifyAudience(resp.Aud, audience); err != nil {
			return fmt.Errorf("invalid audience: expected %s: %w", audience, err)
		}
	}

	t.logger.Debugf("Opaque token validation successful via introspection")
	return nil
}

// introspectionKey scopes a cached verdict to the trust settings and this
// instance's issuer, client and audience.
func (t *TraefikOidc) introspectionKey(token string) string {
	if ns := t.tokenCache.Namespace(); ns != "" {
		return t.trustID + ns + "|" + token
	}
	return t.trustID + token
}
