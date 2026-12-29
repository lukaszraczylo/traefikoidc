package traefikoidc

import (
	"encoding/json"
)

// REDACTED is the placeholder value for sensitive information
const REDACTED = "[REDACTED]"

// marshalDCR builds the JSON/YAML-safe representation of the dynamic
// client registration config, redacting the initial access token.
func marshalDCR(d *DynamicClientRegistrationConfig) map[string]interface{} {
	if d == nil {
		return nil
	}
	m := make(map[string]interface{})
	m["enabled"] = d.Enabled
	m["persistCredentials"] = d.PersistCredentials
	m["storageBackend"] = d.StorageBackend
	m["initialAccessToken"] = REDACTED
	m["registrationEndpoint"] = d.RegistrationEndpoint
	m["credentialsFile"] = d.CredentialsFile
	m["redisKeyPrefix"] = d.RedisKeyPrefix
	return m
}

// configToMap is the redacted map behind MarshalJSON and MarshalYAML. The field
// list is hand-maintained for Yaegi: add new Config fields here and redact
// secrets.
func (c Config) configToMap() map[string]interface{} {
	result := make(map[string]interface{})

	result["providerURL"] = c.ProviderURL
	result["clientID"] = c.ClientID
	result["callbackURL"] = c.CallbackURL
	result["logoutURL"] = c.LogoutURL
	result["postLogoutRedirectURI"] = c.PostLogoutRedirectURI
	result["scopes"] = c.Scopes
	result["forceHTTPS"] = c.ForceHTTPS
	result["logLevel"] = c.LogLevel
	result["rateLimit"] = c.RateLimit
	result["excludedURLs"] = c.ExcludedURLs
	result["allowedUserDomains"] = c.AllowedUserDomains
	result["allowedUsers"] = c.AllowedUsers
	result["allowedRolesAndGroups"] = c.AllowedRolesAndGroups

	result["audience"] = c.Audience
	result["resource"] = c.Resource
	result["cookiePrefix"] = c.CookiePrefix
	result["cookieDomain"] = c.CookieDomain
	result["userIdentifierClaim"] = c.UserIdentifierClaim
	result["groupClaimName"] = c.GroupClaimName
	result["roleClaimName"] = c.RoleClaimName
	result["oidcEndSessionURL"] = c.OIDCEndSessionURL
	result["revocationURL"] = c.RevocationURL
	result["introspectionURL"] = c.IntrospectionURL
	result["headers"] = c.Headers
	result["allowedClaims"] = c.AllowedClaims
	result["extraAuthParams"] = c.ExtraAuthParams
	result["refreshGracePeriodSeconds"] = c.RefreshGracePeriodSeconds
	result["maxRefreshTokenAgeSeconds"] = c.MaxRefreshTokenAgeSeconds
	result["sessionMaxAge"] = c.SessionMaxAge
	result["overrideScopes"] = c.OverrideScopes
	result["disableReplayDetection"] = c.DisableReplayDetection
	result["requireTokenIntrospection"] = c.RequireTokenIntrospection
	result["allowOpaqueTokens"] = c.AllowOpaqueTokens
	result["strictAudienceValidation"] = c.StrictAudienceValidation
	result["enablePKCE"] = c.EnablePKCE
	result["allowPrivateIPAddresses"] = c.AllowPrivateIPAddresses
	result["allowUnauthenticatedPreflight"] = c.AllowUnauthenticatedPreflight
	result["streamingRefresh"] = c.StreamingRefresh
	result["minimalHeaders"] = c.MinimalHeaders
	result["stripAuthCookies"] = c.StripAuthCookies
	result["cookiePath"] = c.CookiePath
	result["hostOnlyCookies"] = c.HostOnlyCookies
	result["enableBackchannelLogout"] = c.EnableBackchannelLogout
	result["enableFrontchannelLogout"] = c.EnableFrontchannelLogout
	result["tmbSessionURL"] = c.TMBSessionURL
	result["tmbClaims"] = c.TMBClaims
	result["backchannelLogoutURL"] = c.BackchannelLogoutURL
	result["frontchannelLogoutURL"] = c.FrontchannelLogoutURL
	result["caCertPath"] = c.CACertPath
	result["caCertPEM"] = c.CACertPEM
	result["insecureSkipVerify"] = c.InsecureSkipVerify
	result["clientAuthMethod"] = c.ClientAuthMethod
	result["clientAssertionKeyID"] = c.ClientAssertionKeyID
	result["clientAssertionAlg"] = c.ClientAssertionAlg
	result["clientAssertionKeyPath"] = c.ClientAssertionKeyPath
	result["perSourceLoginRateLimit"] = c.PerSourceLoginRateLimit
	result["trustedProxies"] = c.TrustedProxies
	result["enableBearerAuth"] = c.EnableBearerAuth
	result["bearerIdentifierClaim"] = c.BearerIdentifierClaim
	result["stripAuthorizationHeader"] = c.StripAuthorizationHeader
	result["bearerEmitWWWAuthenticate"] = c.BearerEmitWWWAuthenticate
	result["bearerOverridesCookie"] = c.BearerOverridesCookie
	result["maxTokenAgeSeconds"] = c.MaxTokenAgeSeconds
	result["maxIdentifierLength"] = c.MaxIdentifierLength
	result["bearerFailureThreshold"] = c.BearerFailureThreshold
	result["bearerFailureWindowSeconds"] = c.BearerFailureWindowSeconds
	result["bearerFailurePenaltySeconds"] = c.BearerFailurePenaltySeconds

	result["clientSecret"] = REDACTED
	result["sessionEncryptionKey"] = REDACTED
	result["clientAssertionPrivateKey"] = REDACTED

	if c.Redis != nil {
		redisMap := make(map[string]interface{})
		redisMap["enabled"] = c.Redis.Enabled
		redisMap["address"] = c.Redis.Address
		redisMap["password"] = REDACTED
		redisMap["db"] = c.Redis.DB
		redisMap["poolSize"] = c.Redis.PoolSize
		redisMap["cacheMode"] = c.Redis.CacheMode
		result["redis"] = redisMap
	}

	if c.DynamicClientRegistration != nil {
		result["dynamicClientRegistration"] = marshalDCR(c.DynamicClientRegistration)
	}

	if c.SecurityHeaders != nil {
		result["securityHeaders"] = c.SecurityHeaders
	}

	return result
}

// MarshalJSON redacts secrets (no type aliases, for Yaegi).
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.configToMap())
}

// MarshalYAML redacts secrets (no type aliases, for Yaegi).
func (c Config) MarshalYAML() (interface{}, error) {
	return c.configToMap(), nil
}

// MarshalJSON redacts secrets (no type aliases, for Yaegi).
func (r RedisConfig) MarshalJSON() ([]byte, error) {
	result := make(map[string]interface{})
	result["enabled"] = r.Enabled
	result["address"] = r.Address
	result["password"] = REDACTED
	result["db"] = r.DB
	result["poolSize"] = r.PoolSize
	result["cacheMode"] = r.CacheMode

	return json.Marshal(result)
}

// MarshalYAML redacts secrets (no type aliases, for Yaegi).
func (r RedisConfig) MarshalYAML() (interface{}, error) {
	result := make(map[string]interface{})
	result["enabled"] = r.Enabled
	result["address"] = r.Address
	result["password"] = REDACTED
	result["db"] = r.DB
	result["poolSize"] = r.PoolSize
	result["cacheMode"] = r.CacheMode

	return result, nil
}
