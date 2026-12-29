// Package traefikoidc is a Traefik middleware plugin for OIDC authentication
// (Google, Azure AD and generic providers), with token refresh and sessions.
package traefikoidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"text/template"
	"time"

	telemetry "github.com/lukaszraczylo/oss-telemetry"
	"golang.org/x/time/rate"
)

const (
	ConstSessionTimeout = 86400
)

// telemetryStartupOnce keeps the anonymous "plugin loaded" ping to one per
// process: New runs per route, and oss-telemetry deduplicates only server-side.
var telemetryStartupOnce sync.Once

// isTestMode reports whether the code runs in a test.
func isTestMode() bool {
	if os.Getenv("SUPPRESS_DIAGNOSTIC_LOGS") == "1" {
		return true
	}

	if strings.Contains(os.Args[0], ".test") ||
		strings.Contains(os.Args[0], "go_build_") ||
		os.Getenv("GO_TEST") == "1" ||
		runtime.Compiler == "yaegi" {
		return true
	}

	for _, arg := range os.Args {
		if strings.Contains(arg, "-test") {
			return true
		}
	}

	return false
}

// mergeScopes combines default scopes with user-provided scopes, removing duplicates.
func mergeScopes(defaultScopes, userScopes []string) []string {
	if len(userScopes) == 0 {
		return append([]string(nil), defaultScopes...)
	}

	seen := make(map[string]bool)
	var result []string

	for _, scope := range defaultScopes {
		if !seen[scope] {
			seen[scope] = true
			result = append(result, scope)
		}
	}

	for _, scope := range userScopes {
		if !seen[scope] {
			seen[scope] = true
			result = append(result, scope)
		}
	}

	return result
}

// defaultExcludedURLs are paths served without authentication.
var defaultExcludedURLs = map[string]struct{}{
	"/favicon": {},
}

// headerTemplateFuncMap returns the functions of custom header templates:
// default, toJson (nil and "" give "", so an absent claim sends no header) and
// get, limited to the claims whitelist. get's runtime check is the only
// enforcement: static validation cannot parse its arguments.
func headerTemplateFuncMap(allowedClaims map[string]bool) template.FuncMap {
	if allowedClaims == nil {
		allowedClaims = safeClaimsFields
	}
	return template.FuncMap{
		"default": func(defaultVal interface{}, val interface{}) interface{} {
			if val == nil || val == "" {
				return defaultVal
			}
			return val
		},
		"toJson": func(val interface{}) (string, error) {
			if val == nil || val == "" {
				return "", nil
			}
			b, err := json.Marshal(val)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		"get": func(m interface{}, key string) interface{} {
			if !allowedClaims[key] {
				return ""
			}
			if mapVal, ok := m.(map[string]interface{}); ok {
				if val, exists := mapVal[key]; exists {
					return val
				}
			}
			return ""
		},
	}
}

// New creates the TraefikOidc handler. It fails on missing or invalid
// configuration, for example a short encryption key.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	telemetryStartupOnce.Do(func() {
		// Only release builds send the ping (see version.go).
		if traefikoidcPluginVersion != devPluginVersion {
			telemetry.Send("traefikoidc", traefikoidcPluginVersion)
		}
	})
	// Do not write "return NewWithContext(...)": the conversion to http.Handler
	// wraps a typed nil when compiled, and under Yaegi v0.16.1 it zeroes both
	// results, hiding the error (#151).
	t, err := NewWithContext(ctx, config, next, name)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// NewWithContext is New with a context that controls the goroutine lifecycle.
func NewWithContext(ctx context.Context, config *Config, next http.Handler, name string) (*TraefikOidc, error) {
	if config == nil {
		config = CreateConfig()
	}

	logger := NewLogger(config.LogLevel)

	// Fail closed on invalid configuration: an empty or short SessionEncryptionKey
	// must never fall back to a public key, which would let anyone forge sessions.
	// The Yaegi plugin analyzer passes with the key in .traefik.yml testData.
	if err := config.Validate(); err != nil {
		// Log the reason: for a nil handler Traefik reports only "invalid handler type:
		// <nil>".
		logger.Errorf("traefikoidc: invalid configuration, middleware not built: %v", err)
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	// Validate already rejected a malformed list, so the error is nil here.
	trustedProxies, _ := parseTrustedProxies(config.TrustedProxies)
	// Setup HTTP client
	caPool, err := config.loadCACertPool()
	if err != nil {
		return nil, fmt.Errorf("failed to load CA certificates: %w", err)
	}
	trustID, err := tlsTrustID(config)
	if err != nil {
		return nil, fmt.Errorf("failed to load CA certificates: %w", err)
	}
	if config.InsecureSkipVerify {
		logger.Errorf("SECURITY WARNING: InsecureSkipVerify is enabled for the OIDC provider. TLS certificate verification is DISABLED. Do not use in production.")
	}
	var httpClient *http.Client
	if config.HTTPClient != nil {
		httpClient = config.HTTPClient
	} else {
		defaultCfg := DefaultHTTPClientConfig()
		defaultCfg.RootCAs = caPool
		defaultCfg.InsecureSkipVerify = config.InsecureSkipVerify
		httpClient = CreatePooledHTTPClient(defaultCfg)
	}
	tokenCfg := TokenHTTPClientConfig()
	tokenCfg.RootCAs = caPool
	tokenCfg.InsecureSkipVerify = config.InsecureSkipVerify
	tokenHTTPClient := CreatePooledHTTPClient(tokenCfg)
	goroutineWG := &sync.WaitGroup{}
	cacheManager, releaseCache := acquireCacheManager(config)
	cacheManagerKept := false
	defer func() {
		if !cacheManagerKept {
			releaseCache()
		}
	}()

	var pluginCtx context.Context
	var cancelFunc context.CancelFunc
	if ctx != nil {
		pluginCtx, cancelFunc = context.WithCancel(ctx)
	} else {
		pluginCtx, cancelFunc = context.WithCancel(context.Background())
	}

	t := &TraefikOidc{
		cacheManager:        cacheManager,
		releaseCacheManager: releaseCache,
		next:                next,
		name:                name,
		goroutineWG:         goroutineWG,
		redirURLPath:        config.CallbackURL,
		logoutURLPath: func() string {
			if config.LogoutURL == "" {
				return config.CallbackURL + "/logout"
			}
			return config.LogoutURL
		}(),
		postLogoutRedirectURI: func() string {
			if config.PostLogoutRedirectURI == "" {
				return "/"
			}
			return config.PostLogoutRedirectURI
		}(),
		tokenBlacklist:     cacheManager.GetSharedTokenBlacklist(),
		tokenTypeCache:     cacheManager.GetSharedTokenTypeCache(), // Cache for token type detection
		jwkCache:           cacheManager.sharedJWKCache(trustID),
		trustID:            trustID,
		metadataCache:      cacheManager.sharedMetadataCache(trustID),
		introspectionCache: cacheManager.GetSharedIntrospectionCache(), // Cache for introspection results
		clientID:           config.ClientID,
		clientSecret:       config.ClientSecret,
		clientAuthMethod: func() string {
			if config.ClientAuthMethod != "" {
				return config.ClientAuthMethod
			}
			return "client_secret_post"
		}(),
		audience: func() string {
			if config.Audience != "" {
				return config.Audience
			}
			if config.Resource != "" {
				return config.Resource
			}
			return config.ClientID
		}(),
		explicitAudience: config.Audience,
		roleClaimName: func() string {
			if config.RoleClaimName != "" {
				return config.RoleClaimName
			}
			return "roles" // Backward compatible default
		}(),
		groupClaimName: func() string {
			if config.GroupClaimName != "" {
				return config.GroupClaimName
			}
			return "groups" // Backward compatible default
		}(),
		userIdentifierClaim: func() string {
			if config.UserIdentifierClaim != "" {
				return config.UserIdentifierClaim
			}
			return "email" // Backward compatible default
		}(),
		forceHTTPS:                config.ForceHTTPS,
		enablePKCE:                config.EnablePKCE,
		extraAuthParams:           config.ExtraAuthParams,
		resource:                  config.Resource,
		overrideScopes:            config.OverrideScopes,
		strictAudienceValidation:  config.StrictAudienceValidation,
		allowOpaqueTokens:         config.AllowOpaqueTokens,
		requireTokenIntrospection: config.RequireTokenIntrospection,
		disableReplayDetection:    config.DisableReplayDetection,
		// Endpoint overrides are applied in updateMetadataEndpoints, so they survive
		// every refresh.
		configRevocationURL:    config.RevocationURL,
		configEndSessionURL:    config.OIDCEndSessionURL,
		configIntrospectionURL: config.IntrospectionURL,
		// Seed the overrides so that a failed discovery does not lose them. The readers
		// read these metadataMu-guarded fields, not metadataSnapshot.
		revocationURL:    config.RevocationURL,
		endSessionURL:    config.OIDCEndSessionURL,
		introspectionURL: config.IntrospectionURL,
		scopes: func() []string {
			userProvidedScopes := deduplicateScopes(config.Scopes)

			if config.OverrideScopes {
				return userProvidedScopes
			}

			defaultSystemScopes := []string{"openid", "profile", "email"}
			return deduplicateScopes(mergeScopes(defaultSystemScopes, userProvidedScopes))
		}(),
		limiter:               rate.NewLimiter(rate.Limit(config.RateLimit), config.RateLimit),
		perSourceLimiter:      newPerSourceAuthLimiter(config.PerSourceLoginRateLimit).withTrustedProxies(trustedProxies),
		trustedProxies:        trustedProxies,
		tokenCache:            cacheManager.GetSharedTokenCache(),
		httpClient:            httpClient,
		tokenHTTPClient:       tokenHTTPClient,
		excludedURLs:          createStringMap(config.ExcludedURLs),
		allowedUserDomains:    createCaseInsensitiveStringMap(config.AllowedUserDomains),
		allowedUsers:          createCaseInsensitiveStringMap(config.AllowedUsers),
		allowedRolesAndGroups: createStringMap(config.AllowedRolesAndGroups),
		initComplete:          make(chan struct{}),
		logger:                logger,
		refreshGracePeriod: func() time.Duration {
			if config.RefreshGracePeriodSeconds > 0 {
				return time.Duration(config.RefreshGracePeriodSeconds) * time.Second
			}
			return 60 * time.Second
		}(),
		maxRefreshTokenAge: func() time.Duration {
			// 0 (or unset) disables the heuristic; negative is rejected by Validate.
			if config.MaxRefreshTokenAgeSeconds > 0 {
				return time.Duration(config.MaxRefreshTokenAgeSeconds) * time.Second
			}
			return 0
		}(),
		tokenCleanupStopChan:          make(chan struct{}),
		metadataRefreshStopChan:       make(chan struct{}),
		ctx:                           pluginCtx,
		cancelFunc:                    cancelFunc,
		suppressDiagnosticLogs:        isTestMode(),
		securityHeadersApplier:        config.GetSecurityHeadersApplier(),
		scopeFilter:                   NewScopeFilter(logger), // NEW - for discovery-based scope filtering
		dcrConfig:                     config.DynamicClientRegistration,
		dcrSessionKey:                 config.SessionEncryptionKey,
		allowPrivateIPAddresses:       config.AllowPrivateIPAddresses,
		allowUnauthenticatedPreflight: config.AllowUnauthenticatedPreflight,
		streamingRefresh:              config.StreamingRefresh,
		allowLoopbackHosts:            isLoopbackProviderURL(config.ProviderURL),
		minimalHeaders:                config.MinimalHeaders,
		stripAuthCookies:              config.StripAuthCookies,
		enableBackchannelLogout:       config.EnableBackchannelLogout,
		enableFrontchannelLogout:      config.EnableFrontchannelLogout,
		tmbSessionURLPath:             config.TMBSessionURL,
		tmbClaims:                     config.TMBClaims,
		backchannelLogoutPath:         normalizeLogoutPath(config.BackchannelLogoutURL),
		frontchannelLogoutPath:        normalizeLogoutPath(config.FrontchannelLogoutURL),
		sessionInvalidationCache:      cacheManager.GetSharedSessionInvalidationCache(),
		refreshResultCache:            cacheManager.GetSharedRefreshResultCache(),
		refreshSealKey:                deriveRefreshSealKey(config.SessionEncryptionKey),
		enableBearerAuth:              config.EnableBearerAuth,
		stripAuthorizationHeader:      config.StripAuthorizationHeader,
		bearerEmitWWWAuthenticate:     config.BearerEmitWWWAuthenticate,
		bearerOverridesCookie:         config.BearerOverridesCookie,
		bearerIdentifierClaim: func() string {
			if config.BearerIdentifierClaim != "" {
				return config.BearerIdentifierClaim
			}
			return "sub"
		}(),
		maxIdentifierLength: func() int {
			if config.MaxIdentifierLength > 0 {
				return config.MaxIdentifierLength
			}
			return 256
		}(),
		maxTokenAge: func() time.Duration {
			if config.MaxTokenAgeSeconds > 0 {
				return time.Duration(config.MaxTokenAgeSeconds) * time.Second
			}
			return 24 * time.Hour
		}(),
		bearerFailureThreshold: func() int {
			if config.BearerFailureThreshold > 0 {
				return config.BearerFailureThreshold
			}
			return 20
		}(),
		bearerFailureWindow: func() time.Duration {
			if config.BearerFailureWindowSeconds > 0 {
				return time.Duration(config.BearerFailureWindowSeconds) * time.Second
			}
			return 60 * time.Second
		}(),
		bearerFailurePenalty: func() time.Duration {
			if config.BearerFailurePenaltySeconds > 0 {
				return time.Duration(config.BearerFailurePenaltySeconds) * time.Second
			}
			return 60 * time.Second
		}(),
	}
	t.httpClient = t.guardRedirects(t.httpClient)
	t.tokenHTTPClient = t.guardRedirects(t.tokenHTTPClient)

	if config.EnableFrontchannelLogout && trustedProxies == nil {
		t.logger.Warnf("enableFrontchannelLogout without trustedProxies: no per-client cap, so one client can fill the %d front-channel logout records", maxFrontchannelMarkers)
	}

	if config.Audience != "" && config.Audience != config.ClientID {
		t.logger.Infof("Custom audience configured: %s", config.Audience)
	} else {
		t.logger.Debugf("No custom audience specified, using clientID as audience: %s", t.clientID)
	}

	if t.resource != "" {
		t.logger.Infof("RFC 8707 resource indicator configured: %s (effective audience: %s)", t.resource, t.audience)
	}

	// Bearer auth is M2M: it needs an explicit audience so tokens for another
	// resource cannot be replayed here. "email" is refused as identifier: without
	// email_verified it is spoofable with federated IdPs.
	if config.EnableBearerAuth {
		if config.Audience == "" && config.Resource == "" {
			cancelFunc()
			return nil, fmt.Errorf("EnableBearerAuth=true requires Audience or Resource to be set explicitly (cannot default to clientID — that path accepts ID tokens)")
		}
		if t.bearerIdentifierClaim == "email" {
			cancelFunc()
			return nil, fmt.Errorf("enableBearerAuth=true with bearerIdentifierClaim=%q is rejected: email-based identity without email_verified enforcement is a spoofing vector for federated IdPs (use \"sub\" or a custom claim; cookie-path userIdentifierClaim is unaffected)", t.bearerIdentifierClaim)
		}
		if !config.StrictAudienceValidation {
			t.logger.Infof("EnableBearerAuth=true with StrictAudienceValidation=false: recommend enabling strict audience validation for hardening")
		}
		if len(t.allowedUserDomains) > 0 && t.bearerIdentifierClaim != "sub" {
			t.logger.Infof("allowedUserDomains does not apply to bearer tokens with bearerIdentifierClaim=%q: list them in allowedUsers", t.bearerIdentifierClaim)
		}
		t.bearerFailureTracker = newBearerFailureTracker(
			t.bearerFailureThreshold, t.bearerFailureWindow, t.bearerFailurePenalty,
		)
		t.logger.Infof("Bearer-token auth enabled: audience=%q identifierClaim=%q stripAuthz=%t bearerOverridesCookie=%t maxTokenAge=%s",
			config.Audience, t.bearerIdentifierClaim, t.stripAuthorizationHeader, t.bearerOverridesCookie, t.maxTokenAge)
	}

	// 0 means 24 hours.
	sessionMaxAge := time.Duration(config.SessionMaxAge) * time.Second
	sessionManager, err := NewSessionManager(config.SessionEncryptionKey, config.ForceHTTPS, config.CookieDomain, config.CookiePrefix, sessionMaxAge, t.logger)
	if err != nil {
		cancelFunc()
		return nil, fmt.Errorf("failed to create session manager: %w", err)
	}
	t.sessionManager = sessionManager
	if config.CookiePath != "" {
		t.sessionManager.cookiePath = config.CookiePath
		t.logger.Debugf("Using configured cookie path: %s", config.CookiePath)
	}
	if config.HostOnlyCookies {
		t.sessionManager.useHostOnlyCookies()
	}
	t.errorRecoveryManager = NewErrorRecoveryManager(t.logger)

	tokenResilienceConfig := DefaultTokenResilienceConfig()
	t.tokenResilienceManager = NewTokenResilienceManager(tokenResilienceConfig, t.logger)

	// An error return below would leave both managers' GracefulDegradation
	// registered forever (the Done goroutine is not yet running), so clean up unless
	// initSucceeded.
	initSucceeded := false
	defer func() {
		if !initSucceeded {
			t.errorRecoveryManager.Close()
			t.tokenResilienceManager.Close()
		}
	}()

	// One upstream refresh per refresh_token, against invalid_grant when the IdP
	// rotates refresh tokens.
	t.refreshCoordinator = NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), t.logger)

	if config.ClientAuthMethod == "private_key_jwt" {
		signer, err := buildClientAssertionSignerFromConfig(config)
		if err != nil {
			cancelFunc()
			return nil, fmt.Errorf("failed to build client assertion signer: %w", err)
		}
		t.clientAssertion = signer
	}

	t.extractClaimsFunc = extractClaims
	t.initiateAuthenticationFunc = func(rw http.ResponseWriter, req *http.Request, session *SessionData, redirectURL string) {
		t.defaultInitiateAuthentication(rw, req, session, redirectURL)
	}
	// Used when DCR later provisions a private_key_jwt client.
	t.dcrClientAssertionBuilder = func() (*ClientAssertionSigner, error) {
		return buildClientAssertionSignerFromConfig(config)
	}

	for k, v := range defaultExcludedURLs {
		t.excludedURLs[k] = v
	}

	t.tokenVerifier = t
	t.jwtVerifier = t
	t.tokenExchanger = t

	t.headerTemplates = make(map[string]*template.Template)

	funcMap := headerTemplateFuncMap(claimsWhitelist(config.AllowedClaims))

	for _, header := range config.Headers {
		tmpl := template.New(header.Name).Funcs(funcMap).Option("missingkey=zero")

		parsedTmpl, err := tmpl.Parse(header.Value)
		if err != nil {
			// Fail closed: never run without a configured identity or security header.
			return nil, fmt.Errorf("failed to parse header template for %s: %w", header.Name, err)
		}

		t.headerTemplates[header.Name] = parsedTmpl
		logger.Debugf("Parsed template for header %s: %s", header.Name, header.Value)
	}

	// Register before adopting any process-global singleton task: a concurrent
	// Close (Traefik reload) reads this counter to decide whether it is the last
	// instance and may stop the shared task.
	registerLiveInstance()

	// StartMonitoring clamps the interval to MinMemoryMonitorInterval; tests use
	// MemoryMonitor.Refresh.
	memoryMonitor := GetGlobalMemoryMonitor()
	memoryMonitor.StartMonitoring(pluginCtx, DefaultMemoryMonitorInterval)
	logger.Debug("Started global memory monitoring")

	logger.Debugf("TraefikOidc.New: Final t.scopes initialized to: %v", t.scopes)

	// A full URL as callbackURL never matches: ServeHTTP compares req.URL.Path.
	logger.Debugf("TraefikOidc.New: callbackURL (redirURLPath) configured as: %q", t.redirURLPath)
	logger.Debugf("TraefikOidc.New: logoutURLPath configured as: %q", t.logoutURLPath)

	t.providerURL = config.ProviderURL
	t.tokenCache.trust = trustID
	t.tokenCache.SetNamespace(t.tokenCacheNamespace())

	rm := GetResourceManager()

	rm.AddReference(name)

	if t.goroutineWG != nil {
		t.goroutineWG.Add(1)
	}
	go func() {
		defer func() {
			if t.goroutineWG != nil {
				t.goroutineWG.Done()
			}
			// Recover from panics to prevent goroutine leaks
			if r := recover(); r != nil {
				t.safeLogErrorf("Initialize metadata goroutine panic recovered: %v", r)
			}
		}()
		t.runMetadataInit(config.ProviderURL, metadataRecoveryBackoff())
	}()

	if pluginCtx != nil {
		go func() {
			<-pluginCtx.Done()
			_ = t.Close() // Safe to ignore: cleanup on context cancellation
		}()
	}

	initSucceeded = true
	cacheManagerKept = true
	return t, nil
}

// metadataRecoveryFetchTimeout bounds one background discovery request.
const metadataRecoveryFetchTimeout = 15 * time.Second

// metadataRecoveryBackoff paces background discovery after startup discovery
// fails: 5s, doubling up to 60s, with jitter.
func metadataRecoveryBackoff() RetryConfig {
	return RetryConfig{
		InitialDelay:  5 * time.Second,
		MaxDelay:      60 * time.Second,
		BackoffFactor: 2,
		EnableJitter:  true,
	}
}

// runMetadataInit runs startup discovery and keeps retrying in the background on
// failure, so recovery needs no request.
func (t *TraefikOidc) runMetadataInit(providerURL string, backoff RetryConfig) {
	if t.initializeMetadata(providerURL) || providerURL == "" {
		return
	}
	t.recoverMetadataInBackground(providerURL, backoff)
}

// recoverMetadataInBackground retries discovery with backoff until it
// succeeds, another path has adopted metadata, or the instance closes.
// Instances that share providerURL also share the metadata cache, so after the
// first success the others adopt the cached document without a fetch.
func (t *TraefikOidc) recoverMetadataInBackground(providerURL string, backoff RetryConfig) {
	if t.metadataCache == nil || t.httpClient == nil {
		return
	}
	ctx := t.lifecycleCtx()
	pacer := NewRetryExecutor(backoff, t.logger)
	for attempt := 1; ; attempt++ {
		timer := time.NewTimer(pacer.calculateDelay(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if t.metadataReady() {
			return
		}

		fetchCtx, cancel := context.WithTimeout(ctx, metadataRecoveryFetchTimeout)
		metadata, err := t.metadataCache.GetProviderMetadata(fetchCtx, providerURL, t.httpClient)
		cancel()
		if err != nil || metadata == nil {
			t.logMetadataRecoveryFailure(attempt, err)
			continue
		}
		t.updateMetadataEndpoints(metadata)
		if !t.metadataReady() {
			t.logMetadataRecoveryFailure(attempt, fmt.Errorf("discovery document has no usable issuer"))
			continue
		}
		t.safeLogInfo(fmt.Sprintf("Recovered OIDC provider metadata for middleware %q in the background", t.name))
		return
	}
}

// Background recovery logs the first metadataRecoveryLoudAttempts failures and
// then every metadataRecoveryLogEvery-th at ERROR, the rest at DEBUG, so a
// permanently wrong providerURL does not flood the log.
const (
	metadataRecoveryLoudAttempts = 3
	metadataRecoveryLogEvery     = 10
)

// metadataRecoveryLogLoud reports whether a failed background attempt logs at ERROR.
func metadataRecoveryLogLoud(attempt int) bool {
	return attempt <= metadataRecoveryLoudAttempts || attempt%metadataRecoveryLogEvery == 0
}

func (t *TraefikOidc) logMetadataRecoveryFailure(attempt int, err error) {
	if metadataRecoveryLogLoud(attempt) {
		t.safeLogErrorf("Provider metadata for middleware %q still unavailable (background attempt %d): %v", t.name, attempt, err)
		return
	}
	t.safeLogDebugf("Provider metadata for middleware %q still unavailable (background attempt %d): %v", t.name, attempt, err)
}

// initializeMetadata fetches the discovery document of providerURL, applies it
// and reports whether it was adopted.
func (t *TraefikOidc) initializeMetadata(providerURL string) bool {
	t.safeLogDebug("Starting provider metadata discovery")

	// Always close initComplete.
	defer func() {
		select {
		case <-t.initComplete:
			// Already closed, do nothing
		default:
			close(t.initComplete)
		}
	}()

	var metadata *ProviderMetadata
	var err error
	if t.errorRecoveryManager != nil {
		metadata, err = t.metadataCache.GetMetadataWithRecovery(t.lifecycleCtx(), providerURL, t.httpClient, t.logger, t.errorRecoveryManager)
	} else {
		metadata, err = t.metadataCache.GetMetadata(providerURL, t.httpClient, t.logger)
	}
	if err != nil {
		if t.lifecycleCtx().Err() != nil {
			t.safeLogDebugf("Provider metadata discovery for middleware %q stopped: instance closed", t.name)
			return false
		}
		t.safeLogErrorf("Failed to get provider metadata for middleware %q: %v", t.name, err)
		return false
	}

	if metadata != nil {
		t.safeLogDebug("Successfully initialized provider metadata")
		t.updateMetadataEndpoints(metadata)
		return true
	}

	t.safeLogError("Received nil metadata during initialization")
	return false
}

// Names of discovered endpoints. jwks_uri, authorization and token have no
// config override; revocation, end_session and introspection have one.
const (
	discoveredEndpointNameJWKSURI       = "jwks_uri"
	discoveredEndpointNameAuthorization = "authorization"
	discoveredEndpointNameToken         = "token"
	discoveredEndpointNameRevocation    = "revocation"
	discoveredEndpointNameEndSession    = "end_session"
	discoveredEndpointNameIntrospection = "introspection"
)

// discoveredEndpointHasNoOverride reports whether dropping the named endpoint for
// a scheme downgrade breaks it: no config override exists, or none is set.
func (t *TraefikOidc) discoveredEndpointHasNoOverride(name string) bool {
	switch name {
	case discoveredEndpointNameJWKSURI, discoveredEndpointNameAuthorization, discoveredEndpointNameToken:
		return true
	case discoveredEndpointNameRevocation:
		return t.configRevocationURL == ""
	case discoveredEndpointNameEndSession:
		return t.configEndSessionURL == ""
	case discoveredEndpointNameIntrospection:
		return t.configIntrospectionURL == ""
	default:
		return false
	}
}

// updateMetadataEndpoints adopts discovered endpoints after validation, applies
// config overrides and may run Dynamic Client Registration.
func (t *TraefikOidc) updateMetadataEndpoints(metadata *ProviderMetadata) {
	// SSRF defense: a discovery document is attacker-controlled if the provider or
	// its TLS is compromised, so drop endpoints at blocked addresses. Recompute the
	// loopback allowance from providerURL: tests build the struct directly.
	allowLoopback := isLoopbackProviderURL(t.providerURL)
	sanitize := func(name, raw string) string {
		if err := t.validateDiscoveredEndpoint(raw, allowLoopback); err != nil {
			t.logger.Errorf("Ignoring discovered %s endpoint %q: %v", name, raw, err)
			// Log an https-pin drop loudly when no override replaces the endpoint.
			if errors.Is(err, ErrDiscoveredEndpointSchemeDowngrade) && t.discoveredEndpointHasNoOverride(name) {
				t.logger.Errorf("SECURITY: dropped the discovered %s endpoint %q: it is plaintext http while providerURL %q is https, and this check has no override; requests needing the %s endpoint will fail until the provider serves it over https", name, raw, t.providerURL, name)
			}
			return ""
		}
		return raw
	}
	metadata.JWKSURL = sanitize(discoveredEndpointNameJWKSURI, metadata.JWKSURL)
	metadata.AuthURL = sanitize(discoveredEndpointNameAuthorization, metadata.AuthURL)
	metadata.TokenURL = sanitize(discoveredEndpointNameToken, metadata.TokenURL)
	metadata.RevokeURL = sanitize(discoveredEndpointNameRevocation, metadata.RevokeURL)
	metadata.EndSessionURL = sanitize(discoveredEndpointNameEndSession, metadata.EndSessionURL)
	metadata.RegistrationURL = sanitize("registration", metadata.RegistrationURL)
	metadata.IntrospectionURL = sanitize(discoveredEndpointNameIntrospection, metadata.IntrospectionURL)
	// Introspection sends the client secret by HTTP Basic, so pin it to the
	// provider's host, or a poisoned document could steal the secret.
	if metadata.IntrospectionURL != "" && t.providerURL != "" && !sameHost(metadata.IntrospectionURL, t.providerURL) {
		t.logger.Errorf("Ignoring introspection endpoint %q: host does not match configured providerURL", metadata.IntrospectionURL)
		metadata.IntrospectionURL = ""
	}
	// Token and revocation endpoints are not host-pinned: providers such as Google
	// serve them on another host. validateDiscoveredEndpoint is their SSRF gate.
	if metadata.TokenURL != "" && t.providerURL != "" && !sameHost(metadata.TokenURL, t.providerURL) {
		t.logger.Debugf("Accepted discovered token endpoint on a different host than providerURL: %s", metadata.TokenURL)
	}
	if metadata.RevokeURL != "" && t.providerURL != "" && !sameHost(metadata.RevokeURL, t.providerURL) {
		t.logger.Debugf("Accepted discovered revocation endpoint on a different host than providerURL: %s", metadata.RevokeURL)
	}

	// Pin the issuer, the trust anchor of JWT validation, to the provider host. On
	// mismatch keep the old value, so validation fails closed.
	discoveredIssuer := metadata.Issuer
	if discoveredIssuer != "" && t.providerURL != "" && !sameHost(discoveredIssuer, t.providerURL) {
		t.logger.Errorf("Ignoring discovered issuer %q: host does not match configured providerURL", discoveredIssuer)
		discoveredIssuer = ""
	}
	// Operator overrides win and skip the SSRF and host checks: they are as trusted
	// as providerURL and validated by isValidSecureURL.
	if t.configRevocationURL != "" {
		metadata.RevokeURL = t.configRevocationURL
	}
	if t.configEndSessionURL != "" {
		metadata.EndSessionURL = t.configEndSessionURL
	}
	if t.configIntrospectionURL != "" {
		metadata.IntrospectionURL = t.configIntrospectionURL
	}

	t.metadataMu.Lock()

	// An empty or rejected issuer keeps the old one: wiping it on a bad refresh
	// would break authentication.
	if discoveredIssuer == "" {
		discoveredIssuer = t.issuerURL
	}

	// Likewise, an empty endpoint keeps the previous good value.
	preserveGood := func(newV, cur string) string {
		if newV == "" && cur != "" {
			return cur
		}
		return newV
	}
	t.jwksURL = preserveGood(metadata.JWKSURL, t.jwksURL)
	t.scopesSupported = metadata.ScopesSupported // Store supported scopes from discovery
	t.authURL = preserveGood(metadata.AuthURL, t.authURL)
	t.tokenURL = preserveGood(metadata.TokenURL, t.tokenURL)
	t.issuerURL = discoveredIssuer
	t.revocationURL = metadata.RevokeURL
	t.endSessionURL = metadata.EndSessionURL
	t.introspectionURL = metadata.IntrospectionURL // OAuth 2.0 Token Introspection endpoint (RFC 7662)
	t.registrationURL = metadata.RegistrationURL   // OIDC Dynamic Client Registration endpoint (RFC 7591)

	// Copy under the lock for the logging below.
	introspectionURL := t.introspectionURL
	registrationURL := t.registrationURL

	// Hot-path readers load this snapshot instead of taking metadataMu.
	t.metadataSnapshot.Store(&MetadataSnapshot{
		IssuerURL:        discoveredIssuer,
		JWKSURL:          metadata.JWKSURL,
		TokenURL:         metadata.TokenURL,
		AuthURL:          metadata.AuthURL,
		RevocationURL:    metadata.RevokeURL,
		EndSessionURL:    metadata.EndSessionURL,
		IntrospectionURL: metadata.IntrospectionURL,
		RegistrationURL:  metadata.RegistrationURL,
	})

	t.metadataMu.Unlock()

	if introspectionURL != "" {
		t.logger.Debugf("Token introspection endpoint discovered: %s", introspectionURL)
		if t.allowOpaqueTokens {
			t.logger.Debugf("Opaque token support enabled with introspection endpoint")
		}
	} else if t.allowOpaqueTokens || t.requireTokenIntrospection {
		t.logger.Infof("⚠️  Opaque tokens enabled but no introspection endpoint available from provider")
	}

	if registrationURL != "" {
		t.logger.Debugf("Dynamic client registration endpoint discovered: %s", registrationURL)
	}

	// Dynamic Client Registration. dcrMu makes the check and the registration one
	// step, so a concurrent refresh cannot register a second client.
	t.dcrMu.Lock()
	// dcrRegistrationNeeded reads clientID under metadataMu, which DCR writes under.
	if t.dcrConfig != nil && t.dcrConfig.Enabled && t.dcrRegistrationNeeded() {
		t.performDynamicClientRegistration()
	}
	t.dcrMu.Unlock()
}

// dcrRegistrationNeeded reports that no client is installed or its secret expires
// within 5 minutes; without the latter an expired secret would never be renewed.
func (t *TraefikOidc) dcrRegistrationNeeded() bool {
	t.metadataMu.RLock()
	hasClient := t.clientID != ""
	exp := t.clientSecretExpiresAt
	t.metadataMu.RUnlock()
	if !hasClient {
		return true
	}
	if exp <= 0 {
		return false // non-expiring secret → keep the installed client
	}
	return time.Now().Add(5 * time.Minute).After(time.Unix(exp, 0))
}

// performDynamicClientRegistration registers a client with the provider.
func (t *TraefikOidc) performDynamicClientRegistration() {
	t.logger.Info("Dynamic Client Registration enabled - registering client with provider")

	if t.dynamicClientRegistrar == nil {
		t.dynamicClientRegistrar = NewDynamicClientRegistrar(
			t.httpClient,
			t.logger,
			t.dcrConfig,
			t.providerURL,
		)
		// Some IdPs grant only scopes registered at DCR.
		t.dynamicClientRegistrar.scopes = append([]string(nil), t.scopes...)
		t.dynamicClientRegistrar.SetIntegrityKey(t.dcrSessionKey)

		if t.dcrConfig.PersistCredentials {
			store, err := NewDCRCredentialsStore(t.dcrConfig, t.cacheManager, t.logger)
			if err != nil {
				t.logger.Errorf("Failed to create DCR credentials store: %v", err)
				// Continue without persistence - registration will still work
			} else {
				t.dynamicClientRegistrar.SetStore(store)
				t.logger.Debugf("DCR credentials store initialized with backend: %s", t.dcrConfig.StorageBackend)
			}
		}
	}

	// updateMetadataEndpoints writes registrationURL concurrently.
	t.metadataMu.RLock()
	registrationEndpoint := t.registrationURL
	t.metadataMu.RUnlock()
	if t.dcrConfig.RegistrationEndpoint != "" {
		registrationEndpoint = t.dcrConfig.RegistrationEndpoint
	}

	ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
	defer cancel()

	resp, err := t.dynamicClientRegistrar.RegisterClient(ctx, registrationEndpoint)
	if err != nil {
		t.logger.Errorf("Dynamic Client Registration failed: %v", err)
		return
	}

	t.metadataMu.Lock()
	t.clientID = resp.ClientID
	t.clientSecret = resp.ClientSecret
	t.clientSecretExpiresAt = resp.ClientSecretExpiresAt
	// Use the auth method the client was registered with; the IdP overrides the
	// static configuration.
	if t.dynamicClientRegistrar != nil {
		t.clientAuthMethod = t.dynamicClientRegistrar.EffectiveTokenEndpointAuthMethod()
	}
	if t.audience == "" {
		t.audience = resp.ClientID // Default audience to client ID
	}
	t.tokenCache.SetNamespace(t.tokenCacheNamespace())
	// DCR can provision private_key_jwt without static configuration, so build the
	// signer here, or token exchanges fail with invalid_client. Write it under
	// metadataMu, which clientCredentials reads under.
	if t.clientAuthMethod == "private_key_jwt" && t.clientAssertion == nil {
		if t.dcrClientAssertionBuilder == nil {
			t.logger.Errorf("DCR registered a private_key_jwt client but no client-assertion signer builder is configured; token exchanges will fail")
		} else if signer, err := t.dcrClientAssertionBuilder(); err != nil {
			t.logger.Errorf("DCR registered a private_key_jwt client but no client-assertion signer could be built: %v", err)
		} else {
			t.clientAssertion = signer
		}
	}
	t.metadataMu.Unlock()

	t.logger.Infof("Dynamic Client Registration successful - client_id: %s", resp.ClientID)

	if resp.ClientSecretExpiresAt > 0 {
		expiresAt := time.Unix(resp.ClientSecretExpiresAt, 0)
		t.logger.Infof("Client secret expires at: %s", expiresAt.Format(time.RFC3339))
	}
	if resp.RegistrationClientURI != "" {
		t.logger.Debugf("Registration management URI: %s", resp.RegistrationClientURI)
	}
}

// startMetadataRefresh registers a singleton task that refreshes provider
// metadata every 2 hours.
func (t *TraefikOidc) startMetadataRefresh(providerURL string) {
	rm := GetResourceManager()
	// The task name hashes trustID and providerURL, so each realm gets its own task.
	hash := sha256.Sum256([]byte(t.trustID + providerURL))
	taskName := "singleton-metadata-refresh-" + hex.EncodeToString(hash[:])[0:6]

	refreshFunc := func() {
		if t.metadataCache == nil || t.httpClient == nil {
			return
		}

		metadata, err := t.metadataCache.GetMetadata(providerURL, t.httpClient, t.logger)
		if err != nil {
			t.safeLogErrorf("Failed to refresh provider metadata: %v", err)
			return
		}

		if metadata != nil {
			t.updateMetadataEndpoints(metadata)
			t.safeLogDebug("Successfully refreshed provider metadata")
		}
	}

	err := rm.RegisterBackgroundTask(taskName, 2*time.Hour, refreshFunc)
	if err != nil {
		t.logger.Errorf("Failed to register metadata refresh task: %v", err)
		return
	}

	if !rm.IsTaskRunning(taskName) {
		_ = rm.StartBackgroundTask(taskName) // Safe to ignore: task registration succeeded, start is best-effort
		t.logger.Debug("Started singleton metadata refresh task")
	} else {
		t.logger.Debug("Metadata refresh task already running, skipping duplicate")
	}
}

// attemptMetadataRecovery fetches provider metadata once, for requests that
// arrive while metadata is missing.
func (t *TraefikOidc) attemptMetadataRecovery() {
	if t.metadataCache == nil || t.httpClient == nil {
		return
	}

	metadata, err := t.metadataCache.GetMetadata(t.providerURL, t.httpClient, t.logger)
	if err != nil {
		t.safeLogDebugf("Metadata recovery attempt failed: %v", err)
		return
	}

	if metadata != nil {
		t.updateMetadataEndpoints(metadata)
		t.safeLogInfo("Successfully recovered OIDC provider metadata - service restored")
	}
}

// createCaseInsensitiveStringMap returns the items lowercased as a set.
func createCaseInsensitiveStringMap(items []string) map[string]struct{} {
	result := make(map[string]struct{})
	for _, item := range items {
		result[lowerASCII(item)] = struct{}{}
	}
	return result
}

// buildFullURL joins scheme, host and path; an absolute URL in path is returned
// as is.
func buildFullURL(scheme, host, path string) string {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}

	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	return fmt.Sprintf("%s://%s%s", scheme, host, path)
}

// tokenCacheNamespace identifies the verification context of this instance.
func (t *TraefikOidc) tokenCacheNamespace() string {
	return t.providerURL + "|" + t.clientID + "|" + t.audience
}
