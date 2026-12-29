// Package traefikoidc provides OIDC authentication middleware for Traefik.
// This file holds the token validators. They read session values from the
// *requestState snapshot, not session.GetX(), to avoid repeated RLocks on
// sessionMutex: each costs about milliseconds under Yaegi.
package traefikoidc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// isUserAuthenticatedRS dispatches to the validator of the configured provider.
// The results are authenticated, needsRefresh and expired.
func (t *TraefikOidc) isUserAuthenticatedRS(rs *requestState) (bool, bool, bool) {
	if t.isAzureProvider() {
		return t.validateAzureTokensRS(rs)
	} else if t.isGoogleProvider() {
		return t.validateGoogleTokensRS(rs)
	}
	return t.validateStandardTokensRS(rs)
}

// validateGoogleTokensRS is the standard validation, kept as a hook for Google.
func (t *TraefikOidc) validateGoogleTokensRS(rs *requestState) (bool, bool, bool) {
	return t.validateStandardTokensRS(rs)
}

// accessTokenUnexpired checks exp, iat and nbf of a signature-verified token.
// The lenient-audience path needs it: jwt.Verify stops at aud before them. It
// shares verifyTimeClaims with jwt.Verify, so iat stays optional.
func (t *TraefikOidc) accessTokenUnexpired(token string) bool {
	parsed, err := parseJWT(token)
	if err != nil {
		return false
	}
	return verifyTimeClaims(parsed.Claims) == nil
}

// validateTokenExpiryRS decides the session state from the token's expiry.
func (t *TraefikOidc) validateTokenExpiryRS(rs *requestState, token string) (bool, bool, bool) {
	// Final gate: check the blacklist again, so a revoked but cached token is never
	// authenticated if the call order changes.
	if t.isTokenBlacklisted(token) {
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	cachedClaims, found := t.tokenCache.Get(token)
	if !found {
		t.logger.Debug("Claims not found in cache after successful token verification")
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	expClaim, ok := cachedClaims["exp"].(float64)
	if !ok {
		t.logger.Error("Failed to get expiration time ('exp' claim) from verified token")
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	expTimeObj := time.Unix(int64(expClaim), 0)
	nowObj := time.Now()

	// Allow the ClockSkewToleranceFuture leeway of jwt.Verify, else a token it just
	// accepted would count as expired.
	if nowObj.After(expTimeObj.Add(ClockSkewToleranceFuture)) {
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	refreshThreshold := nowObj.Add(t.refreshGracePeriod)
	if expTimeObj.Before(refreshThreshold) {
		if rs.refreshToken != "" {
			return true, true, false
		}
		return true, false, false
	}

	return true, false, false
}

// validateStandardTokensRS validates the tokens of a standard OIDC session.
//
//nolint:gocognit,gocyclo // Mirrors validateStandardTokens complexity by design.
func (t *TraefikOidc) validateStandardTokensRS(rs *requestState) (bool, bool, bool) {
	if !rs.authenticated {
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, false
	}

	if rs.accessToken == "" {
		if rs.refreshToken != "" {
			// Grace-period check on the ID token, used only without an access token.
			if rs.idToken != "" {
				parts := strings.Split(rs.idToken, ".")
				if len(parts) == 3 {
					if claimsData, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
						var claims map[string]interface{}
						if err := json.Unmarshal(claimsData, &claims); err == nil {
							if expClaim, ok := claims["exp"].(float64); ok {
								expTime := time.Unix(int64(expClaim), 0)
								if time.Now().After(expTime) {
									expiredDuration := time.Since(expTime)
									if expiredDuration > t.refreshGracePeriod {
										return false, false, true
									}
								}
							}
						}
					}
				}
			}
			return false, true, false
		}
		return false, false, true
	}

	dotCount := strings.Count(rs.accessToken, ".")
	isOpaqueToken := dotCount != 2

	if isOpaqueToken {
		if t.allowOpaqueTokens {
			if err := t.validateOpaqueToken(rs.accessToken); err != nil {
				// validateOpaqueToken returns introspectToken's *HTTPError unwrapped: under
				// Yaegi v0.16.1 errors.As panics for an interpreted target type, and a wrapped
				// error cannot be unwrapped. See asHTTPError in error_recovery.go.
				// HTTPError.Message embeds up to 10 KiB of IdP-controlled body text, so it must
				// not reach the substring match: a 401/403/429 whose body says "revoked" is not
				// a verdict on the token. Only validateOpaqueToken's own messages may.
				_, isHTTPError := err.(*HTTPError)
				errMsg := err.Error()
				isTokenInvalid := !isHTTPError && (strings.Contains(errMsg, "token is not active") ||
					strings.Contains(errMsg, "revoked") ||
					strings.Contains(errMsg, "token has expired"))
				if isTokenInvalid {
					if rs.refreshToken != "" {
						return false, true, false
					}
					return false, false, true
				}
				// Network errors and non-200 responses say nothing about the token: only 200
				// with active=false means "not active" (RFC 7662 s2.2, s2.3). With
				// requireTokenIntrospection fail closed, else fall through to the ID token.
				if t.requireTokenIntrospection {
					if rs.refreshToken != "" {
						return false, true, false
					}
					return false, false, true
				}
			} else {
				if rs.idToken != "" {
					return t.validateTokenExpiryRS(rs, rs.idToken)
				}
				// Without an ID token nothing verifies the access token (Azure Graph tokens are
				// unverifiable): refresh or re-authenticate, never authenticate.
				if rs.refreshToken != "" {
					return false, true, false
				}
				return false, false, true
			}
		}

		// No successful introspection: fall back to the ID token.
		if rs.idToken == "" {
			if rs.refreshToken != "" {
				return false, true, false
			}
			// Nothing left to verify the opaque token against (introspection off or failed):
			// fail closed.
			return false, false, true
		}
		if err := t.verifyToken(rs.idToken); err != nil {
			if strings.Contains(err.Error(), "token has expired") {
				if rs.refreshToken != "" {
					return false, true, false
				}
				return false, false, true
			}
			if rs.refreshToken != "" {
				return false, true, false
			}
			return false, false, true
		}
		return t.validateTokenExpiryRS(rs, rs.idToken)
	}

	accessTokenValid := false
	lenientAudienceOnly := false
	var accessVerifyErr error
	if err := t.verifyToken(rs.accessToken); err != nil {
		accessVerifyErr = err
		if errors.Is(err, errInvalidAudience) {
			if t.strictAudienceValidation {
				if rs.refreshToken != "" {
					return false, true, false
				}
				return false, false, true
			}
			// Lenient audience: the signature verified, only aud went unchecked. Fall
			// through to the ID token.
			lenientAudienceOnly = true
		}
	} else {
		accessTokenValid = true
	}

	if rs.idToken == "" {
		if accessTokenValid {
			return t.validateTokenExpiryRS(rs, rs.accessToken)
		}
		if lenientAudienceOnly {
			// Lenient audience without an ID token: jwt.Verify stopped at aud before exp, so
			// require the time claims to hold or an expired token would pass.
			if !t.accessTokenUnexpired(rs.accessToken) {
				if rs.refreshToken != "" {
					return false, true, false
				}
				return false, false, true
			}
			if rs.refreshToken != "" {
				return true, true, false
			}
			return true, false, false
		}
		// The access token failed verification and no ID token corroborates it: fail closed.
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	if err := t.verifyToken(rs.idToken); err != nil {
		if strings.Contains(err.Error(), "token has expired") {
			if rs.refreshToken != "" {
				return false, true, false
			}
			return false, false, true
		}
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	if accessTokenValid {
		return t.validateTokenExpiryRS(rs, rs.accessToken)
	}
	// The ID token is valid but the access token expired (verifyToken checks the
	// signature before exp): refresh instead of forwarding a stale token upstream.
	if accessVerifyErr != nil && strings.Contains(accessVerifyErr.Error(), "token has expired") {
		if rs.refreshToken != "" {
			return true, true, false
		}
		return false, false, true
	}
	return t.validateTokenExpiryRS(rs, rs.idToken)
}

// validateAzureTokensRS validates the tokens of an Azure session.
func (t *TraefikOidc) validateAzureTokensRS(rs *requestState) (bool, bool, bool) {
	if !rs.authenticated {
		if rs.refreshToken != "" {
			return false, true, false
		}
		// No refresh token: fail without asking for a refresh.
		return false, false, false
	}

	if rs.accessToken != "" {
		if strings.Count(rs.accessToken, ".") == 2 {
			if t.isUnverifiableAzureAccessToken(rs.accessToken) {
				if rs.idToken != "" {
					if err := t.verifyToken(rs.idToken); err != nil {
						if rs.refreshToken != "" {
							return false, true, false
						}
						return false, false, true
					}
					return t.validateTokenExpiryRS(rs, rs.idToken)
				}
				// Without an ID token the unverifiable Azure token authenticates only while its
				// exp is in the future.
				if claims, err := extractClaims(rs.accessToken); err != nil {
					if rs.refreshToken != "" {
						return false, true, false
					}
					return false, false, true
				} else {
					// A revoked but cached token must not pass this unverified branch.
					if t.isTokenBlacklisted(rs.accessToken) {
						if rs.refreshToken != "" {
							return false, true, false
						}
						return false, false, true
					}
					// Without a numeric exp nothing bounds an unverified token: fail closed.
					exp, ok := claims["exp"].(float64)
					if !ok || time.Now().After(time.Unix(int64(exp), 0).Add(ClockSkewToleranceFuture)) {
						if rs.refreshToken != "" {
							return false, true, false
						}
						return false, false, true
					}
				}
				return true, false, false
			}
			if err := t.verifyToken(rs.accessToken); err != nil {
				if rs.idToken != "" {
					if err := t.verifyToken(rs.idToken); err != nil {
						if rs.refreshToken != "" {
							return false, true, false
						}
						return false, false, true
					}
					return t.validateTokenExpiryRS(rs, rs.idToken)
				}
				if rs.refreshToken != "" {
					return false, true, false
				}
				return false, false, true
			}
			return t.validateTokenExpiryRS(rs, rs.accessToken)
		}
		if rs.idToken != "" {
			return t.validateTokenExpiryRS(rs, rs.idToken)
		}
		// Never authenticate an unverified opaque token.
		if rs.refreshToken != "" {
			return false, true, false
		}
		return false, false, true
	}

	if rs.idToken != "" {
		if err := t.verifyToken(rs.idToken); err != nil {
			if rs.refreshToken != "" {
				return false, true, false
			}
			return false, false, true
		}
		return t.validateTokenExpiryRS(rs, rs.idToken)
	}

	if rs.refreshToken != "" {
		return false, true, false
	}
	return false, false, true
}
