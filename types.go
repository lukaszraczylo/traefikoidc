// Package traefikoidc provides OIDC authentication middleware for Traefik.
package traefikoidc

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	"golang.org/x/time/rate"
)

// CacheInterface defines the common cache operations
type CacheInterface interface {
	Set(key string, value any, ttl time.Duration)
	Get(key string) (any, bool)
	Delete(key string)
	SetMaxSize(size int)
	Size() int
	Clear()
	Cleanup()
	Close()
	GetStats() map[string]any // For testing and monitoring
}

// AtomicSetIfAbsentCache is an optional atomic check-and-set capability. It is
// separate so that CacheInterface test doubles need not implement it; callers
// type-assert (see checkAndMarkLogoutJTIProcessed).
type AtomicSetIfAbsentCache interface {
	// SetIfAbsent stores value only if key is absent and reports whether it did.
	SetIfAbsent(key string, value any, ttl time.Duration) (bool, error)
}

// TokenVerifier verifies a token's format, signature and claims.
type TokenVerifier interface {
	VerifyToken(token string) error
}

// JWTVerifier verifies a JWT's signature (JWKS) and standard claims.
type JWTVerifier interface {
	VerifyJWTSignatureAndClaims(jwt *JWT, token string) error
}

// TokenExchanger performs code exchange, refresh and revocation.
type TokenExchanger interface {
	ExchangeCodeForToken(ctx context.Context, grantType string, codeOrToken string, redirectURL string, codeVerifier string) (*TokenResponse, error)
	GetNewTokenWithRefreshToken(refreshToken string) (*TokenResponse, error)
	RevokeTokenWithProvider(token, tokenType string) error
}

// ProviderMetadata is the provider's openid-configuration document.
type ProviderMetadata struct {
	Issuer           string   `json:"issuer"`
	AuthURL          string   `json:"authorization_endpoint"`
	TokenURL         string   `json:"token_endpoint"`
	JWKSURL          string   `json:"jwks_uri"`
	RevokeURL        string   `json:"revocation_endpoint"`
	EndSessionURL    string   `json:"end_session_endpoint"`
	IntrospectionURL string   `json:"introspection_endpoint,omitempty"`
	RegistrationURL  string   `json:"registration_endpoint,omitempty"`
	ScopesSupported  []string `json:"scopes_supported,omitempty"`
}

// MetadataSnapshot is an immutable copy of the hot-path provider URLs, published
// in TraefikOidc.metadataSnapshot: one Load instead of several metadataMu RLocks,
// which cost milliseconds under Yaegi. The fields stay written under metadataMu
// too, for the other readers.
type MetadataSnapshot struct {
	IssuerURL        string
	JWKSURL          string
	TokenURL         string
	AuthURL          string
	RevocationURL    string
	EndSessionURL    string
	IntrospectionURL string
	RegistrationURL  string
}

// TraefikOidc is the middleware instance.
type TraefikOidc struct {
	// Hot-path readers load this; others take metadataMu.RLock.
	metadataSnapshot atomic.Value
	// UnixNano of the last metadata recovery attempt; atomic so ServeHTTP throttles
	// without a lock.
	lastMetadataRetryNano int64
	// Requests waiting on initComplete, bounded by maxInitWaiters.
	initWaiters int32
	// 0 until the first non-health request starts the background tasks (CAS).
	firstRequestStarted int32
	// CAS flag: the metadata refresh starts once.
	metadataRefreshStartedAtomic int32
	jwkCache                     JWKCacheInterface
	jwtVerifier                  JWTVerifier
	ctx                          context.Context
	tokenVerifier                TokenVerifier
	next                         http.Handler
	tokenExchanger               TokenExchanger
	tokenBlacklist               CacheInterface
	cacheManager                 *CacheManager // this instance's Redis-config-keyed manager
	releaseCacheManager          func()        // drops this instance's reference to cacheManager
	tokenTypeCache               CacheInterface
	introspectionCache           CacheInterface
	initComplete                 chan struct{}
	limiter                      *rate.Limiter
	perSourceLimiter             *perSourceAuthLimiter // optional per-external-source auth throttle (R185), nil when disabled
	trustedProxies               *trustedProxySet      // nil: client source is RemoteAddr only
	headerTemplates              map[string]*template.Template
	sessionManager               *SessionManager
	tokenCleanupStopChan         chan struct{}
	excludedURLs                 map[string]struct{}
	extractClaimsFunc            func(tokenString string) (map[string]any, error)
	initiateAuthenticationFunc   func(rw http.ResponseWriter, req *http.Request, session *SessionData, redirectURL string)
	metadataCache                *MetadataCache
	trustID                      string
	allowedRolesAndGroups        map[string]struct{}
	allowedUsers                 map[string]struct{}
	allowedUserDomains           map[string]struct{}
	tokenCache                   *TokenCache
	httpClient                   *http.Client
	tokenHTTPClient              *http.Client
	logger                       *Logger
	metadataRefreshStopChan      chan struct{}
	cancelFunc                   context.CancelFunc
	errorRecoveryManager         *ErrorRecoveryManager
	tokenResilienceManager       *TokenResilienceManager
	refreshCoordinator           *RefreshCoordinator
	goroutineWG                  *sync.WaitGroup
	dcrConfig                    *DynamicClientRegistrationConfig
	dynamicClientRegistrar       *DynamicClientRegistrar
	dcrSessionKey                string
	scopeFilter                  *ScopeFilter
	securityHeadersApplier       func(http.ResponseWriter, *http.Request)
	userIdentifierClaim          string
	revocationURL                string
	name                         string
	redirURLPath                 string
	logoutURLPath                string
	tokenURL                     string
	authURL                      string
	endSessionURL                string
	postLogoutRedirectURI        string
	jwksURL                      string
	issuerURL                    string
	groupClaimName               string
	introspectionURL             string
	providerURL                  string
	roleClaimName                string
	audience                     string
	clientID                     string
	clientSecret                 string
	clientAuthMethod             string
	clientAssertion              *ClientAssertionSigner
	// RFC 7591 client_secret_expires_at (unix seconds), 0 for none; guarded by
	// metadataMu. dcrRegistrationNeeded re-registers a lapsed client.
	clientSecretExpiresAt int64

	// Builds the signer when DCR provisions private_key_jwt and construction built
	// none.
	dcrClientAssertionBuilder func() (*ClientAssertionSigner, error)
	registrationURL           string
	// Operator endpoint overrides, which win over discovery. Set at construction and
	// never changed, so read without a lock; empty means use the discovered value.
	configRevocationURL    string
	configEndSessionURL    string
	configIntrospectionURL string
	backchannelLogoutPath  string
	frontchannelLogoutPath string
	scopesSupported        []string
	scopes                 []string
	extraAuthParams        map[string]string
	// RFC 8707 resource indicator (empty or an absolute URI), sent on authorization
	// and on both token grants.
	resource string
	// Config.Audience verbatim, without the defaulting of audience, so buildAuthURL
	// does not send a defaulted audience parameter.
	explicitAudience          string
	refreshGracePeriod        time.Duration
	maxRefreshTokenAge        time.Duration
	metadataMu                sync.RWMutex
	dcrMu                     sync.Mutex
	shutdownOnce              sync.Once
	refreshSealKey            []byte // authenticates refresh results shared through Redis
	sessionInvalidationCache  CacheInterface
	refreshResultCache        CacheInterface
	minimalHeaders            bool
	stripAuthCookies          bool
	enableBackchannelLogout   bool
	enableFrontchannelLogout  bool
	tmbSessionURLPath         string
	tmbClaims                 []string
	requireTokenIntrospection bool
	allowPrivateIPAddresses   bool
	// Config.AllowUnauthenticatedPreflight: lets shouldBypassAuth skip auth for
	// preflight requests.
	allowUnauthenticatedPreflight bool
	// Config.StreamingRefresh.
	streamingRefresh bool
	// Permits loopback hosts in outbound URL validation; derived from a loopback
	// providerURL (local development), never set by the operator.
	allowLoopbackHosts       bool
	disableReplayDetection   bool
	allowOpaqueTokens        bool
	strictAudienceValidation bool
	overrideScopes           bool
	enablePKCE               bool
	forceHTTPS               bool
	suppressDiagnosticLogs   bool

	// Bearer-auth state, set only with EnableBearerAuth.
	bearerIdentifierClaim     string
	bearerFailureTracker      *bearerFailureTracker // record through bearerRecordFailure/Success so penalty-box admissions stay uncounted
	maxTokenAge               time.Duration
	maxIdentifierLength       int
	bearerFailureThreshold    int
	bearerFailureWindow       time.Duration
	bearerFailurePenalty      time.Duration
	enableBearerAuth          bool
	stripAuthorizationHeader  bool
	bearerEmitWWWAuthenticate bool
	bearerOverridesCookie     bool
}
