package traefikoidc

import (
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// TemplatedHeader is a header whose value is a template evaluated per
// authenticated request, such as {{.Claims.email}}.
type TemplatedHeader struct {
	Name string `json:"name"`

	// Template, for example "Bearer {{.AccessToken}}".
	Value string `json:"value"`
}

// Config holds the middleware configuration.
type Config struct {
	DynamicClientRegistration *DynamicClientRegistrationConfig `json:"dynamicClientRegistration,omitempty"`
	Redis                     *RedisConfig                     `json:"redis,omitempty"`
	HTTPClient                *http.Client                     `json:"-"`
	SecurityHeaders           *SecurityHeadersConfig           `json:"securityHeaders,omitempty"`
	PostLogoutRedirectURI     string                           `json:"postLogoutRedirectURI"`
	LogLevel                  string                           `json:"logLevel"`
	LogoutURL                 string                           `json:"logoutURL"`
	ClientID                  string                           `json:"clientID"`
	ClientSecret              string                           `json:"clientSecret"`
	Audience                  string                           `json:"audience,omitempty"`
	CookiePrefix              string                           `json:"cookiePrefix"`
	CallbackURL               string                           `json:"callbackURL"`
	SessionEncryptionKey      string                           `json:"sessionEncryptionKey"`
	ProviderURL               string                           `json:"providerURL"`
	RevocationURL             string                           `json:"revocationURL"`
	UserIdentifierClaim       string                           `json:"userIdentifierClaim,omitempty"`
	GroupClaimName            string                           `json:"groupClaimName,omitempty"`
	RoleClaimName             string                           `json:"roleClaimName,omitempty"`
	CookieDomain              string                           `json:"cookieDomain"`
	OIDCEndSessionURL         string                           `json:"oidcEndSessionURL"`
	// IntrospectionURL overrides the RFC 7662 endpoint, for an IdP that omits it
	// from discovery.
	IntrospectionURL      string            `json:"introspectionURL"`
	Scopes                []string          `json:"scopes"`
	AllowedRolesAndGroups []string          `json:"allowedRolesAndGroups"`
	ExcludedURLs          []string          `json:"excludedURLs"`
	AllowedUserDomains    []string          `json:"allowedUserDomains"`
	AllowedUsers          []string          `json:"allowedUsers"`
	Headers               []TemplatedHeader `json:"headers"`
	// AllowedClaims adds claim names, for example "employee_id", to the built-in
	// whitelist of header templates (validation and the get helper).
	AllowedClaims   []string          `json:"allowedClaims,omitempty"`
	ExtraAuthParams map[string]string `json:"extraAuthParams,omitempty"`
	// Resource is an RFC 8707 resource indicator, an alternative to Audience (single
	// value; see docs/RFC8707.md). Without Audience it also serves as the expected
	// access token audience; see TraefikOidc.explicitAudience.
	Resource                  string `json:"resource,omitempty"`
	RefreshGracePeriodSeconds int    `json:"refreshGracePeriodSeconds"`
	// MaxRefreshTokenAgeSeconds treats a stored refresh token older than this as
	// expired (401 for AJAX, re-login otherwise) instead of retrying grants that fail.
	// IdPs expose no refresh token TTL. Default 21600; 0 disables.
	MaxRefreshTokenAgeSeconds int `json:"maxRefreshTokenAgeSeconds"`
	SessionMaxAge             int `json:"sessionMaxAge"`
	RateLimit                 int `json:"rateLimit"`
	// PerSourceLoginRateLimit caps auth events (callback, login start, forced
	// refresh at the TMB endpoint) per minute per external source IP; 0 disables.
	// Internal, loopback and link-local sources are exempt.
	PerSourceLoginRateLimit int `json:"perSourceLoginRateLimit,omitempty"`
	// TrustedProxies lists CIDRs or IPs of proxies before Traefik. Requests from them
	// take the client address from X-Forwarded-For (right to left, skipping trusted
	// hops) for the login limiter, bearer throttle and front-channel logout quota,
	// which then exempt no internal source. Empty keys on RemoteAddr.
	TrustedProxies            []string `json:"trustedProxies,omitempty"`
	OverrideScopes            bool     `json:"overrideScopes"`
	DisableReplayDetection    bool     `json:"disableReplayDetection,omitempty"`
	RequireTokenIntrospection bool     `json:"requireTokenIntrospection,omitempty"`
	AllowOpaqueTokens         bool     `json:"allowOpaqueTokens,omitempty"`
	StrictAudienceValidation  bool     `json:"strictAudienceValidation,omitempty"`
	EnablePKCE                bool     `json:"enablePKCE"`
	ForceHTTPS                bool     `json:"forceHTTPS"`
	AllowPrivateIPAddresses   bool     `json:"allowPrivateIPAddresses,omitempty"`
	// AllowUnauthenticatedPreflight forwards a CORS preflight (OPTIONS with Origin
	// and Access-Control-Request-Method) without a session check, discarding the
	// response body. Default false: every OPTIONS request needs authentication.
	AllowUnauthenticatedPreflight bool `json:"allowUnauthenticatedPreflight,omitempty"`
	// StreamingRefresh refreshes an expired session on the SSE/WebSocket bypass and
	// rejects when the IdP revoked the grant. Default false.
	StreamingRefresh bool `json:"streamingRefresh,omitempty"`
	MinimalHeaders   bool `json:"minimalHeaders,omitempty"`
	StripAuthCookies bool `json:"stripAuthCookies,omitempty"`
	// CookiePath limits session cookies to a path prefix, so unprotected paths do not
	// receive them (431). Default "/".
	CookiePath string `json:"cookiePath,omitempty"`
	// HostOnlyCookies names the session cookies "__Host-..." and sends them
	// without a Domain, so other hosts of the parent domain cannot set them.
	// Needs HTTPS. Excludes cookieDomain and a cookiePath other than "/".
	// Default false.
	HostOnlyCookies          bool   `json:"hostOnlyCookies,omitempty"`
	EnableBackchannelLogout  bool   `json:"enableBackchannelLogout,omitempty"`
	EnableFrontchannelLogout bool   `json:"enableFrontchannelLogout,omitempty"`
	BackchannelLogoutURL     string `json:"backchannelLogoutURL,omitempty"`
	FrontchannelLogoutURL    string `json:"frontchannelLogoutURL,omitempty"`
	// TMBSessionURL enables the token-mediating endpoint
	// (draft-ietf-oauth-browser-based-apps) at this path, authenticated by the
	// session cookie: GET returns session data and the access token, POST refreshes
	// first. See docs/TMB.md.
	TMBSessionURL string `json:"tmbSessionURL,omitempty"`
	// TMBClaims adds ID token claims to the endpoint's `claims`.
	TMBClaims []string `json:"tmbClaims,omitempty"`
	// CACertPath is a PEM CA bundle for a provider signed by a private CA.
	CACertPath string `json:"caCertPath,omitempty"`
	// CACertPEM is an inline CA bundle; it combines with CACertPath.
	CACertPEM string `json:"caCertPEM,omitempty"`
	// InsecureSkipVerify disables TLS verification of the provider. Local
	// development only; it logs a warning.
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`

	// ClientAuthMethod authenticates the client at the token, revocation and
	// introspection endpoints:
	//
	//   - "client_secret_post" (default): clientSecret in the body.
	//   - "private_key_jwt" (RFC 7523 §2.2): a signed JWT assertion; clientSecret may
	//     be empty and clientAssertionPrivateKey or clientAssertionKeyPath is needed.
	ClientAuthMethod string `json:"clientAuthMethod,omitempty"`

	// ClientAssertionPrivateKey is an inline PEM key (PKCS#8, PKCS#1 or SEC1),
	// exclusive with ClientAssertionKeyPath.
	ClientAssertionPrivateKey string `json:"clientAssertionPrivateKey,omitempty"`

	// ClientAssertionKeyPath is the PEM key file.
	ClientAssertionKeyPath string `json:"clientAssertionKeyPath,omitempty"`

	// ClientAssertionKeyID is the JWS kid; private_key_jwt requires it.
	ClientAssertionKeyID string `json:"clientAssertionKeyID,omitempty"`

	// ClientAssertionAlg: RS*, PS* or ES* (256/384/512). Default RS256.
	ClientAssertionAlg string `json:"clientAssertionAlg,omitempty"`

	// --- Bearer-token auth (opt-in M2M path) ---

	// EnableBearerAuth accepts "Authorization: Bearer" access tokens (M2M): no ID
	// tokens, no cookie session. It requires Audience or Resource. Default false; see
	// docs/BEARER_AUTH.md.
	EnableBearerAuth bool `json:"enableBearerAuth,omitempty"`
	// BearerIdentifierClaim names the principal claim of bearer tokens. Default
	// "sub", apart from UserIdentifierClaim so M2M never relies on an unverified email.
	BearerIdentifierClaim string `json:"bearerIdentifierClaim,omitempty"`
	// StripAuthorizationHeader removes the client's Authorization header before
	// forwarding, on the session, bearer and bypass paths. Default true.
	StripAuthorizationHeader bool `json:"stripAuthorizationHeader,omitempty"`
	// BearerEmitWWWAuthenticate adds WWW-Authenticate to bearer 401 responses
	// (RFC 6750). Default true.
	BearerEmitWWWAuthenticate bool `json:"bearerEmitWWWAuthenticate,omitempty"`
	// BearerOverridesCookie lets a bearer token win over a session cookie. Default
	// false: cookie wins, against injected bearer headers.
	BearerOverridesCookie bool `json:"bearerOverridesCookie,omitempty"`
	// MaxTokenAgeSeconds caps the age of a bearer token by iat. Default 86400.
	MaxTokenAgeSeconds int64 `json:"maxTokenAgeSeconds,omitempty"`
	// MaxIdentifierLength bounds the principal identifier in headers. Default 256.
	MaxIdentifierLength int `json:"maxIdentifierLength,omitempty"`
	// BearerFailureThreshold 401s from one source within the window trigger the
	// throttle. Default 20.
	BearerFailureThreshold int `json:"bearerFailureThreshold,omitempty"`
	// BearerFailureWindowSeconds is that window. Default 60.
	BearerFailureWindowSeconds int `json:"bearerFailureWindowSeconds,omitempty"`
	// BearerFailurePenaltySeconds is the 429 penalty time. Default 60.
	BearerFailurePenaltySeconds int `json:"bearerFailurePenaltySeconds,omitempty"`
}

// loadCACertPool returns the pool of CACertPath and CACertPEM, or (nil, nil) for
// the system store. A source without certificates is an error.
func (c *Config) loadCACertPool() (*x509.CertPool, error) {
	if c.CACertPath == "" && c.CACertPEM == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if c.CACertPath != "" {
		data, err := os.ReadFile(c.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read caCertPath %q: %w", c.CACertPath, err)
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("caCertPath %q: no valid PEM certificates found", c.CACertPath)
		}
	}
	if c.CACertPEM != "" {
		if !pool.AppendCertsFromPEM([]byte(c.CACertPEM)) {
			return nil, fmt.Errorf("caCertPEM: no valid PEM certificates found")
		}
	}
	return pool, nil
}

// RedisConfig configures the Redis cache backend.
type RedisConfig struct {
	KeyPrefix               string `json:"keyPrefix" yaml:"keyPrefix"`
	Address                 string `json:"address" yaml:"address"`
	Password                string `json:"password,omitempty" yaml:"password,omitempty"`
	CacheMode               string `json:"cacheMode" yaml:"cacheMode"`
	WriteTimeout            int    `json:"writeTimeout" yaml:"writeTimeout"`
	CircuitBreakerThreshold int    `json:"circuitBreakerThreshold" yaml:"circuitBreakerThreshold"`
	ConnectTimeout          int    `json:"connectTimeout" yaml:"connectTimeout"`
	ReadTimeout             int    `json:"readTimeout" yaml:"readTimeout"`
	PoolSize                int    `json:"poolSize" yaml:"poolSize"`
	HealthCheckInterval     int    `json:"healthCheckInterval" yaml:"healthCheckInterval"`
	CircuitBreakerTimeout   int    `json:"circuitBreakerTimeout" yaml:"circuitBreakerTimeout"`
	DB                      int    `json:"db" yaml:"db"`
	HybridL1Size            int    `json:"hybridL1Size" yaml:"hybridL1Size"`
	HybridL1MemoryMB        int64  `json:"hybridL1MemoryMB" yaml:"hybridL1MemoryMB"`
	Enabled                 bool   `json:"enabled" yaml:"enabled"`
	EnableCircuitBreaker    bool   `json:"enableCircuitBreaker" yaml:"enableCircuitBreaker"`
	TLSSkipVerify           bool   `json:"tlsSkipVerify" yaml:"tlsSkipVerify"`
	EnableHealthCheck       bool   `json:"enableHealthCheck" yaml:"enableHealthCheck"`
	EnableTLS               bool   `json:"enableTLS" yaml:"enableTLS"`
}

// DynamicClientRegistrationConfig configures RFC 7591 registration.
type DynamicClientRegistrationConfig struct {
	ClientMetadata       *ClientRegistrationMetadata `json:"clientMetadata,omitempty"`
	InitialAccessToken   string                      `json:"initialAccessToken,omitempty"`
	RegistrationEndpoint string                      `json:"registrationEndpoint,omitempty"`
	CredentialsFile      string                      `json:"credentialsFile,omitempty"`
	// StorageBackend of DCR credentials: "file", "redis" (fails without Redis) or
	// "auto" (Redis, else file).
	StorageBackend string `json:"storageBackend,omitempty"`
	// RedisKeyPrefix is the prefix for Redis keys when using Redis storage (default: "dcr:creds:")
	RedisKeyPrefix     string `json:"redisKeyPrefix,omitempty"`
	Enabled            bool   `json:"enabled"`
	PersistCredentials bool   `json:"persistCredentials"`
}

// ClientRegistrationMetadata is the RFC 7591 client metadata.
type ClientRegistrationMetadata struct {
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	TOSURI                  string   `json:"tos_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	SubjectType             string   `json:"subject_type,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	JWKSURI                 string   `json:"jwks_uri,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	DefaultACRValues        []string `json:"default_acr_values,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	DefaultMaxAge           int      `json:"default_max_age,omitempty"`
	RequireAuthTime         bool     `json:"require_auth_time,omitempty"`
}

// SecurityHeadersConfig configures security headers.
type SecurityHeadersConfig struct {
	CustomHeaders                     map[string]string `json:"customHeaders,omitempty"`
	PermissionsPolicy                 string            `json:"permissionsPolicy,omitempty"`
	Profile                           string            `json:"profile"`
	ContentSecurityPolicy             string            `json:"contentSecurityPolicy,omitempty"`
	CrossOriginResourcePolicy         string            `json:"crossOriginResourcePolicy,omitempty"`
	CrossOriginOpenerPolicy           string            `json:"crossOriginOpenerPolicy,omitempty"`
	CrossOriginEmbedderPolicy         string            `json:"crossOriginEmbedderPolicy,omitempty"`
	FrameOptions                      string            `json:"frameOptions,omitempty"`
	ContentTypeOptions                string            `json:"contentTypeOptions,omitempty"`
	XSSProtection                     string            `json:"xssProtection,omitempty"`
	ReferrerPolicy                    string            `json:"referrerPolicy,omitempty"`
	CORSAllowedHeaders                []string          `json:"corsAllowedHeaders,omitempty"`
	CORSAllowedOrigins                []string          `json:"corsAllowedOrigins,omitempty"`
	CORSAllowedMethods                []string          `json:"corsAllowedMethods,omitempty"`
	StrictTransportSecurityMaxAge     int               `json:"strictTransportSecurityMaxAge"`
	CORSMaxAge                        int               `json:"corsMaxAge"`
	StrictTransportSecurityPreload    bool              `json:"strictTransportSecurityPreload"`
	StrictTransportSecuritySubdomains bool              `json:"strictTransportSecuritySubdomains"`
	CORSEnabled                       bool              `json:"corsEnabled"`
	Enabled                           bool              `json:"enabled"`
	CORSAllowCredentials              bool              `json:"corsAllowCredentials"`
	StrictTransportSecurity           bool              `json:"strictTransportSecurity"`
	DisableServerHeader               bool              `json:"disableServerHeader"`
	DisablePoweredByHeader            bool              `json:"disablePoweredByHeader"`
}

const (
	// DefaultRateLimit defines the default rate limit for requests per second
	DefaultRateLimit = 100

	// MinRateLimit defines the minimum allowed rate limit to prevent DOS
	MinRateLimit = 10

	// DefaultLogLevel defines the default logging level
	DefaultLogLevel = "info"

	// MinSessionEncryptionKeyLength defines the minimum length for session encryption key
	MinSessionEncryptionKeyLength = 32
)

// CreateConfig returns a Config with the defaults. ProviderURL, client
// credentials, CallbackURL and SessionEncryptionKey must still be set.
func CreateConfig() *Config {
	c := &Config{
		Scopes:                    []string{"openid", "profile", "email"},
		LogLevel:                  DefaultLogLevel,
		RateLimit:                 DefaultRateLimit,
		ForceHTTPS:                true,  // Secure by default
		EnablePKCE:                false, // PKCE is opt-in
		OverrideScopes:            false, // Default to appending scopes, not overriding
		RefreshGracePeriodSeconds: 60,    // Default grace period of 60 seconds
		MaxRefreshTokenAgeSeconds: 21600, // 6h - conservative heuristic, see field doc
		SecurityHeaders:           createDefaultSecurityConfig(),
		Redis:                     nil, // Redis is disabled by default, configure via Traefik or env vars

		// Bearer defaults; they apply only with EnableBearerAuth.
		EnableBearerAuth:            false,
		BearerIdentifierClaim:       "sub",
		StripAuthorizationHeader:    true,
		BearerEmitWWWAuthenticate:   true,
		BearerOverridesCookie:       false,
		MaxTokenAgeSeconds:          86400,
		MaxIdentifierLength:         256,
		BearerFailureThreshold:      20,
		BearerFailureWindowSeconds:  60,
		BearerFailurePenaltySeconds: 60,
	}

	return c
}

// createDefaultSecurityConfig returns the default security headers.
func createDefaultSecurityConfig() *SecurityHeadersConfig {
	return &SecurityHeadersConfig{
		Enabled: true,
		Profile: "default",

		// Default security headers
		StrictTransportSecurity:           true,
		StrictTransportSecurityMaxAge:     31536000, // 1 year
		StrictTransportSecuritySubdomains: true,
		StrictTransportSecurityPreload:    true,

		FrameOptions:       "DENY",
		ContentTypeOptions: "nosniff",
		XSSProtection:      "1; mode=block",
		ReferrerPolicy:     "strict-origin-when-cross-origin",

		// CORS disabled by default
		CORSEnabled:          false,
		CORSAllowedMethods:   []string{"GET", "POST", "OPTIONS"},
		CORSAllowedHeaders:   []string{"Authorization", "Content-Type"},
		CORSAllowCredentials: false,
		CORSMaxAge:           86400, // 24 hours

		// Security features
		DisableServerHeader:    true,
		DisablePoweredByHeader: true,
	}
}

// ApplyEnvFallbacks fills empty OIDC client and provider fields from
// environment variables; configuration wins.
func (c *Config) ApplyEnvFallbacks() {
	if c.ClientID == "" {
		if v := os.Getenv("OIDC_CLIENT_ID"); v != "" {
			c.ClientID = v
		}
	}
	if c.ClientSecret == "" {
		if v := os.Getenv("OIDC_CLIENT_SECRET"); v != "" {
			c.ClientSecret = v
		}
	}
	if c.ProviderURL == "" {
		if v := os.Getenv("OIDC_PROVIDER_URL"); v != "" {
			c.ProviderURL = v
		}
	}
}

func (c *Config) Validate() error {
	// Apply env fallbacks before the required-field checks.
	c.ApplyEnvFallbacks()
	if _, err := parseTrustedProxies(c.TrustedProxies); err != nil {
		return err
	}
	if c.ProviderURL == "" {
		return fmt.Errorf("providerURL is required")
	}
	if !isValidSecureURL(c.ProviderURL) {
		return fmt.Errorf("providerURL must be a valid HTTPS URL")
	}

	if c.CallbackURL == "" {
		return fmt.Errorf("callbackURL is required")
	}
	if !strings.HasPrefix(c.CallbackURL, "/") {
		return fmt.Errorf("callbackURL must start with /")
	}
	// The callback path is compared with req.URL.Path and used in redirect_uri: a
	// query or fragment never matches and loops the login.
	if strings.ContainsAny(c.CallbackURL, "?#") {
		return fmt.Errorf("callbackURL must not contain a query string or fragment")
	}

	// LogoutURL is compared with the request path too: a query, fragment or relative
	// value silently breaks RP-initiated logout.
	if c.LogoutURL != "" {
		if !strings.HasPrefix(c.LogoutURL, "/") {
			return fmt.Errorf("logoutURL must start with /")
		}
		if strings.ContainsAny(c.LogoutURL, "?#") {
			return fmt.Errorf("logoutURL must not contain a query string or fragment")
		}
	}

	for _, name := range c.TMBClaims {
		if name == "" || len(name) > 128 {
			return fmt.Errorf("tmbClaims entries must be non-empty claim names of at most 128 characters")
		}
	}

	// The TMB path is matched exactly and must not shadow another endpoint.
	if c.TMBSessionURL != "" {
		if !strings.HasPrefix(c.TMBSessionURL, "/") {
			return fmt.Errorf("tmbSessionURL must start with /")
		}
		if strings.ContainsAny(c.TMBSessionURL, "?#\\") || strings.HasPrefix(c.TMBSessionURL, "//") {
			return fmt.Errorf("tmbSessionURL must be a plain absolute path: no query string, fragment, backslash or leading //")
		}
		// Logout handlers run before TMB, so a shared path would never reach it. Compare
		// the effective logout path and normalized channel paths.
		logoutPath := c.LogoutURL
		if logoutPath == "" {
			logoutPath = c.CallbackURL + "/logout"
		}
		for _, owned := range []string{
			c.CallbackURL,
			logoutPath,
			normalizeLogoutPath(c.BackchannelLogoutURL),
			normalizeLogoutPath(c.FrontchannelLogoutURL),
		} {
			if owned != "" && c.TMBSessionURL == owned {
				return fmt.Errorf("tmbSessionURL %q is already used by the callback, logout, back-channel or front-channel logout endpoint", c.TMBSessionURL)
			}
		}
	}

	// With DCR the client credentials do not exist yet, so skip these checks.
	dcrEnabled := c.DynamicClientRegistration != nil && c.DynamicClientRegistration.Enabled
	if !(dcrEnabled && c.ClientID == "") {
		if c.ClientID == "" {
			return fmt.Errorf("clientID is required")
		}
		authMethod := c.ClientAuthMethod
		if authMethod == "" {
			authMethod = "client_secret_post"
		}
		switch authMethod {
		case "client_secret_post", "client_secret_basic":
			if c.ClientSecret == "" {
				return fmt.Errorf("clientSecret is required when clientAuthMethod is %q", authMethod)
			}
		case "private_key_jwt":
			if c.ClientAssertionPrivateKey == "" && c.ClientAssertionKeyPath == "" {
				return fmt.Errorf("clientAssertionPrivateKey or clientAssertionKeyPath is required when clientAuthMethod is private_key_jwt")
			}
			if c.ClientAssertionPrivateKey != "" && c.ClientAssertionKeyPath != "" {
				return fmt.Errorf("only one of clientAssertionPrivateKey or clientAssertionKeyPath may be set")
			}
			if c.ClientAssertionKeyID == "" {
				return fmt.Errorf("clientAssertionKeyID is required when clientAuthMethod is private_key_jwt")
			}
			if c.ClientAssertionAlg != "" && !isSupportedClientAssertionAlg(c.ClientAssertionAlg) {
				return fmt.Errorf("clientAssertionAlg %q is not supported (use RS256/384/512, PS256/384/512, or ES256/384/512)", c.ClientAssertionAlg)
			}
		default:
			return fmt.Errorf("clientAuthMethod %q is not supported", authMethod)
		}
	}

	// Introspection always uses client_secret_basic, so requireTokenIntrospection and
	// allowOpaqueTokens need a secret, unless DCR provides it later.
	if (c.RequireTokenIntrospection || c.AllowOpaqueTokens) && c.ClientSecret == "" && !(dcrEnabled && c.ClientID == "") {
		return fmt.Errorf("clientSecret is required when requireTokenIntrospection or allowOpaqueTokens is enabled (opaque-token introspection authenticates via client_secret_basic)")
	}

	if c.SessionEncryptionKey == "" {
		return fmt.Errorf("sessionEncryptionKey is required")
	}
	if len(c.SessionEncryptionKey) < MinSessionEncryptionKeyLength {
		return fmt.Errorf("sessionEncryptionKey must be at least %d characters long", MinSessionEncryptionKeyLength)
	}

	if c.LogLevel != "" && !isValidLogLevel(c.LogLevel) {
		return fmt.Errorf("logLevel must be one of: debug, info, error")
	}

	for _, url := range c.ExcludedURLs {
		if !strings.HasPrefix(url, "/") {
			return fmt.Errorf("excluded URL must start with /: %s", url)
		}
		if strings.Contains(url, "..") {
			return fmt.Errorf("excluded URL must not contain path traversal: %s", url)
		}
		if strings.Contains(url, "*") {
			return fmt.Errorf("excluded URL must not contain wildcards: %s", url)
		}
	}

	if c.RevocationURL != "" && !isValidSecureURL(c.RevocationURL) {
		return fmt.Errorf("revocationURL must be a valid HTTPS URL")
	}

	if c.OIDCEndSessionURL != "" && !isValidSecureURL(c.OIDCEndSessionURL) {
		return fmt.Errorf("oidcEndSessionURL must be a valid HTTPS URL")
	}
	if c.IntrospectionURL != "" && !isValidSecureURL(c.IntrospectionURL) {
		return fmt.Errorf("introspectionURL must be a valid HTTPS URL")
	}

	if c.PostLogoutRedirectURI != "" && c.PostLogoutRedirectURI != "/" {
		if !isValidSecureURL(c.PostLogoutRedirectURI) && !strings.HasPrefix(c.PostLogoutRedirectURI, "/") {
			return fmt.Errorf("postLogoutRedirectURI must be either a valid HTTPS URL or start with /")
		}
	}

	if c.RateLimit < MinRateLimit {
		return fmt.Errorf("rateLimit must be at least %d", MinRateLimit)
	}

	if c.RefreshGracePeriodSeconds < 0 {
		return fmt.Errorf("refreshGracePeriodSeconds cannot be negative")
	}
	// Seconds become time.Duration; a huge value wraps negative and forces perpetual
	// refresh.
	if int64(c.RefreshGracePeriodSeconds) > math.MaxInt64/int64(time.Second) {
		return fmt.Errorf("refreshGracePeriodSeconds is too large; must be at most %d seconds", math.MaxInt64/int64(time.Second))
	}

	if c.MaxRefreshTokenAgeSeconds < 0 {
		return fmt.Errorf("maxRefreshTokenAgeSeconds cannot be negative")
	}
	// A wrapped negative value would expire every refresh token.
	if int64(c.MaxRefreshTokenAgeSeconds) > math.MaxInt64/int64(time.Second) {
		return fmt.Errorf("maxRefreshTokenAgeSeconds is too large; must be at most %d seconds", math.MaxInt64/int64(time.Second))
	}

	// A negative maxAge would expire every session at once.
	if c.SessionMaxAge < 0 {
		return fmt.Errorf("sessionMaxAge cannot be negative")
	}
	// Overflow of SessionMaxAge * time.Second would expire every session at once.
	if int64(c.SessionMaxAge) > math.MaxInt64/int64(time.Second) {
		return fmt.Errorf("sessionMaxAge is too large; must be at most %d seconds", math.MaxInt64/int64(time.Second))
	}

	// An overflowing bearer duration would disable the age check and throttle.
	for name, v := range map[string]int64{
		"maxTokenAgeSeconds":          c.MaxTokenAgeSeconds,
		"bearerFailureWindowSeconds":  int64(c.BearerFailureWindowSeconds),
		"bearerFailurePenaltySeconds": int64(c.BearerFailurePenaltySeconds),
	} {
		if v > maxDurationSeconds {
			return fmt.Errorf("%s is too large; must be at most %d seconds", name, maxDurationSeconds)
		}
	}
	// The throttle sweep cutoff adds window and penalty.
	if int64(c.BearerFailureWindowSeconds) > 0 && int64(c.BearerFailurePenaltySeconds) > 0 &&
		int64(c.BearerFailureWindowSeconds)+int64(c.BearerFailurePenaltySeconds) > maxDurationSeconds {
		return fmt.Errorf("bearerFailureWindowSeconds plus bearerFailurePenaltySeconds is too large")
	}

	// Validate audience if specified
	if c.Audience != "" {
		if len(c.Audience) > 256 {
			return fmt.Errorf("audience must not exceed 256 characters")
		}

		if strings.HasPrefix(c.Audience, "http://") {
			return fmt.Errorf("audience URL must use HTTPS, not HTTP")
		}

		if strings.Contains(c.Audience, "*") {
			return fmt.Errorf("audience must not contain wildcards")
		}

		if strings.ContainsAny(c.Audience, "\n\r\t\x00") {
			return fmt.Errorf("audience contains invalid characters")
		}
	}

	// Bearer auth must not default the audience to clientID, which would accept ID
	// tokens. NewWithContext checks too.
	if c.EnableBearerAuth && c.Audience == "" && c.Resource == "" {
		return fmt.Errorf("EnableBearerAuth=true requires Audience or Resource to be set explicitly (cannot default to clientID — that path accepts ID tokens)")
	}

	// Validate the RFC 8707 resource indicator if specified
	if c.Resource != "" {
		resource := c.Resource
		if len(resource) > 256 {
			return fmt.Errorf("resource %q must not exceed 256 characters", resource)
		}
		if strings.Contains(resource, "*") {
			return fmt.Errorf("resource %q must not contain wildcards", resource)
		}
		if strings.ContainsAny(resource, "\n\r\t\x00") {
			return fmt.Errorf("resource %q contains invalid characters", resource)
		}

		// RFC 8707 §2: the resource parameter MUST NOT include a fragment.
		if strings.Contains(resource, "#") {
			return fmt.Errorf("resource %q must not contain a fragment", resource)
		}

		u, err := url.Parse(resource)
		if err != nil || !u.IsAbs() {
			return fmt.Errorf("resource %q must be an absolute URI", resource)
		}

		// HTTPS required for http(s) resources (loopback HTTP allowed); other schemes
		// pass.
		if u.Scheme == "http" || u.Scheme == "https" {
			if !isValidSecureURL(resource) {
				return fmt.Errorf("resource %q must be a valid HTTPS URL", resource)
			}
		}
	}

	// Validate Redis configuration if provided
	if c.Redis != nil {
		// Apply env fallbacks and defaults before validating: Redis enabled by env has
		// Enabled false until then, and would otherwise degrade to memory silently.
		c.Redis.ApplyEnvFallbacks()
		c.Redis.ApplyDefaults()
		if c.Redis.Enabled {
			if err := c.Redis.Validate(); err != nil {
				return fmt.Errorf("redis configuration error: %w", err)
			}
		}
	}

	// A max-age of 0 makes browsers remove HSTS (RFC 6797 §6.1), and the value is
	// emitted as is.
	if c.SecurityHeaders != nil && c.SecurityHeaders.StrictTransportSecurity && c.SecurityHeaders.StrictTransportSecurityMaxAge <= 0 {
		return fmt.Errorf("strictTransportSecurityMaxAge must be positive when strictTransportSecurity is enabled")
	}

	// Header templates may use the built-in claims and AllowedClaims.
	allowedClaims := claimsWhitelist(c.AllowedClaims)
	for _, header := range c.Headers {
		if header.Name == "" {
			return fmt.Errorf("header name cannot be empty")
		}
		// A header name must be an RFC 7230 token, or it corrupts the response.
		if strings.ContainsAny(header.Name, " \t:()<>@,;\\\"/[]?={}") || strings.ContainsAny(header.Name, "\r\n\x00") {
			return fmt.Errorf("header name %q contains characters invalid in an HTTP field name", header.Name)
		}
		if header.Value == "" {
			return fmt.Errorf("header value template cannot be empty")
		}
		hasOpen := strings.Contains(header.Value, "{{")
		hasClose := strings.Contains(header.Value, "}}")
		if hasOpen != hasClose {
			return fmt.Errorf("header value '%s' has unbalanced template delimiters (need both {{ and }})", header.Value)
		}
		if !hasOpen {
			// A literal value without template actions is allowed; reject only CR, LF, NUL.
			if strings.ContainsAny(header.Value, "\r\n\x00") {
				return fmt.Errorf("header value for '%s' contains invalid characters (CR/LF/NUL)", header.Name)
			}
			continue
		}

		if strings.Contains(header.Value, "{{.claims") {
			return fmt.Errorf("header template '%s' appears to use lowercase 'claims' - use '{{.Claims...' instead (case sensitive)", header.Value)
		}
		if strings.Contains(header.Value, "{{.accessToken") {
			return fmt.Errorf("header template '%s' appears to use lowercase 'accessToken' - use '{{.AccessToken...' instead (case sensitive)", header.Value)
		}
		if strings.Contains(header.Value, "{{.idToken") {
			return fmt.Errorf("header template '%s' appears to use lowercase 'idToken' - use '{{.IdToken...' instead (case sensitive)", header.Value)
		}
		if strings.Contains(header.Value, "{{.refreshToken") {
			return fmt.Errorf("header template '%s' appears to use lowercase 'refreshToken' - use '{{.RefreshToken...' instead (case sensitive)", header.Value)
		}

		if err := validateTemplateSecure(header.Value, allowedClaims); err != nil {
			return fmt.Errorf("header template '%s' failed security validation: %w", header.Value, err)
		}
	}

	// CORS lists and custom header values go into response headers verbatim: reject
	// CR, LF and NUL.
	checkNoCRLF := func(kind, val string) error {
		if strings.ContainsAny(val, "\r\n\x00") {
			return fmt.Errorf("%s %q contains CR/LF/NUL, which would split the response header", kind, val)
		}
		return nil
	}
	if c.SecurityHeaders != nil {
		for _, v := range c.SecurityHeaders.CORSAllowedMethods {
			if err := checkNoCRLF("CORSAllowedMethods entry", v); err != nil {
				return err
			}
		}
		for _, v := range c.SecurityHeaders.CORSAllowedHeaders {
			if err := checkNoCRLF("CORSAllowedHeaders entry", v); err != nil {
				return err
			}
		}
		for _, v := range c.SecurityHeaders.CORSAllowedOrigins {
			if err := checkNoCRLF("CORSAllowedOrigins entry", v); err != nil {
				return err
			}
		}
		for name, value := range c.SecurityHeaders.CustomHeaders {
			if err := checkNoCRLF("CustomHeaders value", value); err != nil {
				return err
			}
			if err := checkNoCRLF("CustomHeaders name", name); err != nil {
				return err
			}
		}
	}

	// Scopes go into the authorize request: reject empty or spaced entries, and an
	// override without "openid".
	seenOpenID := false
	for i, sc := range c.Scopes {
		s := strings.TrimSpace(sc)
		if s == "" {
			return fmt.Errorf("scope %d must not be empty", i)
		}
		if strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("scope %d must not contain whitespace: %q", i, sc)
		}
		if s == "openid" {
			seenOpenID = true
		}
	}
	if c.OverrideScopes && !seenOpenID {
		return fmt.Errorf("overrideScopes is set but the mandatory \"openid\" scope is missing; add it to scopes")
	}

	// A URL or illegal character in cookieDomain makes browsers drop the cookie,
	// which loops the login.
	if c.CookieDomain != "" {
		if u, err := url.Parse(c.CookieDomain); err == nil && (u.Scheme != "" || u.Host != "") {
			return fmt.Errorf("cookieDomain must be a bare host name or domain (not a full URL): %q", c.CookieDomain)
		}
		if strings.ContainsAny(c.CookieDomain, " \t\r\n;,") {
			return fmt.Errorf("cookieDomain contains characters invalid in a cookie domain: %q", c.CookieDomain)
		}
	}

	// Browsers reject a "__Host-" cookie with a Domain or a narrower Path.
	if c.HostOnlyCookies && (c.CookieDomain != "" || (c.CookiePath != "" && c.CookiePath != "/")) {
		return fmt.Errorf("hostOnlyCookies cannot be combined with cookieDomain or a cookiePath other than \"/\"")
	}

	return nil
}

// safeClaimsFields lists the claims a header template may emit, for both static
// validation and the runtime get helper.
var safeClaimsFields = map[string]bool{
	// Standard OIDC claims
	"email":              true,
	"name":               true,
	"given_name":         true,
	"family_name":        true,
	"preferred_username": true,
	"sub":                true,
	"iss":                true,
	"aud":                true,
	"exp":                true,
	"iat":                true,
	"groups":             true,
	"roles":              true,
	// Common custom claims
	"internal_role": true, // Custom roles field (issue #60)
	"role":          true, // Alternative role field
	"department":    true, // Organization info
	"organization":  true, // Organization info
	// Provider-specific claims
	"realm_access":    true, // Keycloak specific
	"resource_access": true, // Keycloak specific
	"oid":             true, // Azure AD object ID
	"tid":             true, // Azure AD tenant ID
	"upn":             true, // Azure AD User Principal Name
	"hd":              true, // Google hosted domain
	"picture":         true, // Profile picture
	// Additional standard claims
	"locale":         true, // User locale
	"zoneinfo":       true, // Timezone
	"phone_number":   true, // Contact info
	"email_verified": true, // Email verification status
	"updated_at":     true, // Last update time
}

// isValidSecureURL reports an absolute HTTPS URL, or HTTP to a loopback host.
func isValidSecureURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	// Loopback HTTP never leaves the host (RFC 8252).
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return true
	}
	return false
}

// isLoopbackHost reports "localhost" or a loopback IP.
func isLoopbackHost(host string) bool {
	host = canonicalHost(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// isLoopbackProviderURL reports a loopback providerURL, which sets
// allowLoopbackHosts.
func isLoopbackProviderURL(providerURL string) bool {
	pu, err := url.Parse(providerURL)
	if err != nil {
		return false
	}
	return isLoopbackHost(pu.Hostname())
}

// isValidLogLevel reports "debug", "info" or "error".
func isValidLogLevel(level string) bool {
	return level == "debug" || level == "info" || level == "error"
}

// Logger is a three-level logger.
type Logger struct {
	logError *log.Logger
	logInfo  *log.Logger
	logDebug *log.Logger
}

// NewLogger returns a logger for logLevel ("debug", "info", "error").
func NewLogger(logLevel string) *Logger {
	logError := log.New(io.Discard, "ERROR: TraefikOidcPlugin: ", log.Ldate|log.Ltime)
	logInfo := log.New(io.Discard, "INFO: TraefikOidcPlugin: ", log.Ldate|log.Ltime)
	logDebug := log.New(io.Discard, "DEBUG: TraefikOidcPlugin: ", log.Ldate|log.Ltime)

	logError.SetOutput(os.Stderr)

	if logLevel == "debug" || logLevel == "info" {
		logInfo.SetOutput(os.Stdout)
	}
	if logLevel == "debug" {
		logDebug.SetOutput(os.Stdout)
	}

	return &Logger{
		logError: logError,
		logInfo:  logInfo,
		logDebug: logDebug,
	}
}

// Info logs at info level.
func (l *Logger) Info(format string, args ...interface{}) {
	l.logInfo.Printf(format, args...)
}

// Debug logs at debug level.
func (l *Logger) Debug(format string, args ...interface{}) {
	l.logDebug.Printf(format, args...)
}

// Error logs to stderr at every level.
func (l *Logger) Error(format string, args ...interface{}) {
	l.logError.Printf(format, args...)
}

// Infof is Info.
func (l *Logger) Infof(format string, args ...interface{}) {
	l.logInfo.Printf(format, args...)
}

// Debugf is Debug.
func (l *Logger) Debugf(format string, args ...interface{}) {
	l.logDebug.Printf(format, args...)
}

// Errorf is Error.
func (l *Logger) Errorf(format string, args ...interface{}) {
	l.logError.Printf(format, args...)
}

// Warnf logs a warning on the info output.
func (l *Logger) Warnf(format string, args ...interface{}) {
	l.logInfo.Printf("WARN: "+format, args...)
}

// IsDebug reports debug logging, to skip costly formatting under Yaegi.
func (l *Logger) IsDebug() bool {
	if l == nil || l.logDebug == nil {
		return false
	}
	return l.logDebug.Writer() != io.Discard
}

// newNoOpLogger creates a logger that discards all output.
//
// Deprecated: Use GetSingletonNoOpLogger() instead for better memory efficiency.
func newNoOpLogger() *Logger {
	return GetSingletonNoOpLogger()
}

// GetSecurityHeadersApplier returns a function that sets the configured security
// headers, or nil when disabled.
func (c *Config) GetSecurityHeadersApplier() func(http.ResponseWriter, *http.Request) {
	if c.SecurityHeaders == nil || !c.SecurityHeaders.Enabled {
		return nil
	}

	return func(rw http.ResponseWriter, req *http.Request) {
		headers := rw.Header()

		if c.SecurityHeaders.FrameOptions != "" {
			headers.Set("X-Frame-Options", c.SecurityHeaders.FrameOptions)
		}
		if c.SecurityHeaders.ContentTypeOptions != "" {
			headers.Set("X-Content-Type-Options", c.SecurityHeaders.ContentTypeOptions)
		}
		if c.SecurityHeaders.XSSProtection != "" {
			headers.Set("X-XSS-Protection", c.SecurityHeaders.XSSProtection)
		}
		if c.SecurityHeaders.ReferrerPolicy != "" {
			headers.Set("Referrer-Policy", c.SecurityHeaders.ReferrerPolicy)
		}
		if c.SecurityHeaders.ContentSecurityPolicy != "" {
			headers.Set("Content-Security-Policy", c.SecurityHeaders.ContentSecurityPolicy)
		}
		if c.SecurityHeaders.PermissionsPolicy != "" {
			headers.Set("Permissions-Policy", c.SecurityHeaders.PermissionsPolicy)
		}
		if c.SecurityHeaders.CrossOriginResourcePolicy != "" {
			headers.Set("Cross-Origin-Resource-Policy", c.SecurityHeaders.CrossOriginResourcePolicy)
		}
		if c.SecurityHeaders.CrossOriginOpenerPolicy != "" {
			headers.Set("Cross-Origin-Opener-Policy", c.SecurityHeaders.CrossOriginOpenerPolicy)
		}
		if c.SecurityHeaders.CrossOriginEmbedderPolicy != "" {
			headers.Set("Cross-Origin-Embedder-Policy", c.SecurityHeaders.CrossOriginEmbedderPolicy)
		}

		if (req.TLS != nil || req.Header.Get("X-Forwarded-Proto") == "https") && c.SecurityHeaders.StrictTransportSecurity {
			hstsValue := fmt.Sprintf("max-age=%d", c.SecurityHeaders.StrictTransportSecurityMaxAge)
			if c.SecurityHeaders.StrictTransportSecuritySubdomains {
				hstsValue += "; includeSubDomains"
			}
			if c.SecurityHeaders.StrictTransportSecurityPreload {
				hstsValue += "; preload"
			}
			headers.Set("Strict-Transport-Security", hstsValue)
		}

		if c.SecurityHeaders.CORSEnabled {
			origin := req.Header.Get("Origin")
			if origin != "" && isOriginAllowed(origin, c.SecurityHeaders.CORSAllowedOrigins) {
				headers.Set("Access-Control-Allow-Origin", origin)
			}

			if len(c.SecurityHeaders.CORSAllowedMethods) > 0 {
				headers.Set("Access-Control-Allow-Methods", strings.Join(c.SecurityHeaders.CORSAllowedMethods, ", "))
			}
			if len(c.SecurityHeaders.CORSAllowedHeaders) > 0 {
				headers.Set("Access-Control-Allow-Headers", strings.Join(c.SecurityHeaders.CORSAllowedHeaders, ", "))
			}
			if c.SecurityHeaders.CORSAllowCredentials {
				headers.Set("Access-Control-Allow-Credentials", "true")
			}
			if c.SecurityHeaders.CORSMaxAge > 0 {
				headers.Set("Access-Control-Max-Age", strconv.Itoa(c.SecurityHeaders.CORSMaxAge))
			}
		}

		for name, value := range c.SecurityHeaders.CustomHeaders {
			headers.Set(name, value)
		}

		if c.SecurityHeaders.DisableServerHeader {
			headers.Del("Server")
		}
		if c.SecurityHeaders.DisablePoweredByHeader {
			headers.Del("X-Powered-By")
		}
	}
}

const (
	// maxDurationSeconds is the largest whole-second value whose
	// time.Duration product with time.Second does not overflow int64.
	maxDurationSeconds = math.MaxInt64 / int64(time.Second)
	// maxRedisPoolSize bounds the eagerly allocated connection channel.
	maxRedisPoolSize = 10000
)

// Validate checks the Redis configuration.
func (rc *RedisConfig) Validate() error {
	if !rc.Enabled {
		return nil
	}

	if rc.Address == "" {
		return fmt.Errorf("redis address is required when Redis is enabled")
	}

	if rc.CacheMode != "" {
		validModes := map[string]bool{
			"redis":  true,
			"hybrid": true,
			"memory": true,
		}
		if !validModes[rc.CacheMode] {
			return fmt.Errorf("invalid cache mode: %s (must be 'redis', 'hybrid', or 'memory')", rc.CacheMode)
		}
	}

	if rc.PoolSize < 0 {
		return fmt.Errorf("pool size cannot be negative")
	}
	if rc.PoolSize > maxRedisPoolSize {
		return fmt.Errorf("pool size is too large; must be at most %d", maxRedisPoolSize)
	}
	if rc.ConnectTimeout < 0 {
		return fmt.Errorf("connect timeout cannot be negative")
	}
	if rc.ReadTimeout < 0 {
		return fmt.Errorf("read timeout cannot be negative")
	}
	if rc.WriteTimeout < 0 {
		return fmt.Errorf("write timeout cannot be negative")
	}

	if rc.CacheMode == "hybrid" {
		if rc.HybridL1Size < 0 {
			return fmt.Errorf("hybrid L1 size cannot be negative")
		}
		if rc.HybridL1MemoryMB < 0 {
			return fmt.Errorf("hybrid L1 memory cannot be negative")
		}
	}

	if rc.CircuitBreakerThreshold < 0 {
		return fmt.Errorf("circuit breaker threshold cannot be negative")
	}
	if rc.CircuitBreakerTimeout < 0 {
		return fmt.Errorf("circuit breaker timeout cannot be negative")
	}

	if rc.HealthCheckInterval < 0 {
		return fmt.Errorf("health check interval cannot be negative")
	}

	// Out-of-range values wrap (seconds to Duration, threshold to int32), which
	// panics time.NewTicker or trips the breaker at once.
	for name, v := range map[string]int{
		"health check interval":   rc.HealthCheckInterval,
		"circuit breaker timeout": rc.CircuitBreakerTimeout,
	} {
		if int64(v) > maxDurationSeconds {
			return fmt.Errorf("%s is too large; must be at most %d seconds", name, maxDurationSeconds)
		}
	}
	if rc.CircuitBreakerThreshold > math.MaxInt32 {
		return fmt.Errorf("circuit breaker threshold is too large; must be at most %d", math.MaxInt32)
	}

	return nil
}

// ApplyDefaults fills unset fields when Redis is enabled.
func (rc *RedisConfig) ApplyDefaults() {
	// Only apply defaults if Redis is enabled
	if !rc.Enabled {
		return
	}

	if rc.KeyPrefix == "" {
		rc.KeyPrefix = "traefikoidc:"
	}
	if rc.PoolSize == 0 {
		rc.PoolSize = 10
	}
	if rc.ConnectTimeout == 0 {
		rc.ConnectTimeout = 5
	}
	if rc.ReadTimeout == 0 {
		rc.ReadTimeout = 3
	}
	if rc.WriteTimeout == 0 {
		rc.WriteTimeout = 3
	}

	if rc.CacheMode == "" {
		rc.CacheMode = "redis" // Default to redis-only mode for simplicity
	}

	if rc.CacheMode == "hybrid" {
		if rc.HybridL1Size == 0 {
			rc.HybridL1Size = 500
		}
		if rc.HybridL1MemoryMB == 0 {
			rc.HybridL1MemoryMB = 10
		}
	}

	// Zero resilience values get defaults.
	if rc.CircuitBreakerThreshold == 0 {
		rc.CircuitBreakerThreshold = 5
	}
	if rc.CircuitBreakerTimeout == 0 {
		rc.CircuitBreakerTimeout = 60
	}
	if rc.HealthCheckInterval == 0 {
		rc.HealthCheckInterval = 30
	}
}

// ApplyEnvFallbacks fills empty fields from REDIS_* variables; configuration wins.
func (rc *RedisConfig) ApplyEnvFallbacks() {
	if !rc.Enabled {
		// Check if Redis should be enabled from environment
		enabledStr := os.Getenv("REDIS_ENABLED")
		if enabledStr == "true" || enabledStr == "1" {
			rc.Enabled = true
		}
	}

	if !rc.Enabled {
		return
	}

	if rc.Address == "" {
		if addr := os.Getenv("REDIS_ADDRESS"); addr != "" {
			rc.Address = addr
		}
	}

	if rc.Password == "" {
		rc.Password = os.Getenv("REDIS_PASSWORD")
	}

	if rc.KeyPrefix == "" {
		if prefix := os.Getenv("REDIS_KEY_PREFIX"); prefix != "" {
			rc.KeyPrefix = prefix
		}
	}

	if rc.CacheMode == "" {
		if mode := os.Getenv("REDIS_CACHE_MODE"); mode != "" {
			rc.CacheMode = mode
		}
	}

	if rc.DB == 0 {
		if dbStr := os.Getenv("REDIS_DB"); dbStr != "" {
			if db, err := strconv.Atoi(dbStr); err == nil && db > 0 {
				rc.DB = db
			}
		}
	}

	if rc.PoolSize == 0 {
		if poolSizeStr := os.Getenv("REDIS_POOL_SIZE"); poolSizeStr != "" {
			if poolSize, err := strconv.Atoi(poolSizeStr); err == nil && poolSize > 0 {
				rc.PoolSize = poolSize
			}
		}
	}

	if rc.ConnectTimeout == 0 {
		if timeoutStr := os.Getenv("REDIS_CONNECT_TIMEOUT"); timeoutStr != "" {
			if timeout, err := strconv.Atoi(timeoutStr); err == nil && timeout > 0 {
				rc.ConnectTimeout = timeout
			}
		}
	}

	if rc.ReadTimeout == 0 {
		if timeoutStr := os.Getenv("REDIS_READ_TIMEOUT"); timeoutStr != "" {
			if timeout, err := strconv.Atoi(timeoutStr); err == nil && timeout > 0 {
				rc.ReadTimeout = timeout
			}
		}
	}

	if rc.WriteTimeout == 0 {
		if timeoutStr := os.Getenv("REDIS_WRITE_TIMEOUT"); timeoutStr != "" {
			if timeout, err := strconv.Atoi(timeoutStr); err == nil && timeout > 0 {
				rc.WriteTimeout = timeout
			}
		}
	}

	if !rc.EnableTLS {
		if tlsStr := os.Getenv("REDIS_ENABLE_TLS"); tlsStr == "true" || tlsStr == "1" {
			rc.EnableTLS = true
		}
	}

	if !rc.TLSSkipVerify {
		if skipStr := os.Getenv("REDIS_TLS_SKIP_VERIFY"); skipStr == "true" || skipStr == "1" {
			rc.TLSSkipVerify = true
		}
	}

	if rc.HybridL1Size == 0 {
		if sizeStr := os.Getenv("REDIS_HYBRID_L1_SIZE"); sizeStr != "" {
			if size, err := strconv.Atoi(sizeStr); err == nil && size > 0 {
				rc.HybridL1Size = size
			}
		}
	}

	if rc.HybridL1MemoryMB == 0 {
		if memStr := os.Getenv("REDIS_HYBRID_L1_MEMORY_MB"); memStr != "" {
			if mem, err := strconv.ParseInt(memStr, 10, 64); err == nil && mem > 0 {
				rc.HybridL1MemoryMB = mem
			}
		}
	}

	// Resilience variables documented in examples/redis-config.yaml.
	if !rc.EnableCircuitBreaker {
		if env := os.Getenv("REDIS_ENABLE_CIRCUIT_BREAKER"); env == "true" || env == "1" {
			rc.EnableCircuitBreaker = true
		}
	}
	if rc.CircuitBreakerThreshold == 0 {
		if s := os.Getenv("REDIS_CIRCUIT_BREAKER_THRESHOLD"); s != "" {
			if v, err := strconv.Atoi(s); err == nil && v > 0 {
				rc.CircuitBreakerThreshold = v
			}
		}
	}
	if rc.CircuitBreakerTimeout == 0 {
		if s := os.Getenv("REDIS_CIRCUIT_BREAKER_TIMEOUT"); s != "" {
			if v, err := strconv.Atoi(s); err == nil && v > 0 {
				rc.CircuitBreakerTimeout = v
			}
		}
	}
	if !rc.EnableHealthCheck {
		if env := os.Getenv("REDIS_ENABLE_HEALTH_CHECK"); env == "true" || env == "1" {
			rc.EnableHealthCheck = true
		}
	}
	if rc.HealthCheckInterval == 0 {
		if s := os.Getenv("REDIS_HEALTH_CHECK_INTERVAL"); s != "" {
			if v, err := strconv.Atoi(s); err == nil && v > 0 {
				rc.HealthCheckInterval = v
			}
		}
	}
}

// isOriginAllowed reports whether origin matches an entry, exact or wildcard.
func isOriginAllowed(origin string, allowedOrigins []string) bool {
	for _, allowed := range allowedOrigins {
		if origin == allowed || allowed == "*" {
			return true
		}
		// Simple wildcard matching for subdomains
		if strings.Contains(allowed, "*") {
			if strings.HasPrefix(allowed, "https://*.") {
				domain := strings.TrimPrefix(allowed, "https://*.")
				// Honor the scheme: an https wildcard must not admit an http origin, which would
				// be credentialed with AllowCredentials.
				if (strings.HasPrefix(origin, "https://") && strings.HasSuffix(origin, "."+domain)) || origin == "https://"+domain {
					return true
				}
			}
			if strings.HasPrefix(allowed, "http://*.") {
				domain := strings.TrimPrefix(allowed, "http://*.")
				if (strings.HasPrefix(origin, "http://") && strings.HasSuffix(origin, "."+domain)) || origin == "http://"+domain {
					return true
				}
			}
		}
	}
	return false
}
