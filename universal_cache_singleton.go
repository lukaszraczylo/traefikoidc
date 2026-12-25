package traefikoidc

import (
	"context"
	"sync"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/resilience"
)

// UniversalCacheManager manages all cache instances using the universal cache
// It runs a single consolidated cleanup goroutine for all caches, reducing
// goroutine count and CPU overhead compared to per-cache cleanup routines.
type UniversalCacheManager struct {
	sharedBackend            backends.CacheBackend
	ctx                      context.Context
	tokenTypeCache           *UniversalCache
	jwkCache                 *UniversalCache
	sessionCache             *UniversalCache
	introspectionCache       *UniversalCache
	tokenCache               *UniversalCache
	metadataCache            *UniversalCache
	dcrCredentialsCache      *UniversalCache // DCR credentials storage for distributed environments
	sessionInvalidationCache *UniversalCache // Session invalidation cache for backchannel/front-channel logout
	refreshResultCache       *UniversalCache // Short-lived cross-replica refresh-result dedup (paired with RefreshCoordinator)
	logger                   *Logger
	blacklistCache           *UniversalCache
	cancel                   context.CancelFunc
	wg                       sync.WaitGroup
	mu                       sync.RWMutex
	cleanupStarted           bool
}

var (
	universalCacheRegistryMu sync.Mutex
	universalCacheRegistry   = map[string]*UniversalCacheManager{}
)

// GetUniversalCacheManager returns the shared in-memory universal cache manager.
func GetUniversalCacheManager(logger *Logger) *UniversalCacheManager {
	return GetUniversalCacheManagerWithConfig(logger, nil)
}

// GetUniversalCacheManagerWithConfig returns the universal cache manager for the
// given Redis config. Equal normalized configs share one manager; nil or
// disabled Redis shares the default in-memory one.
func GetUniversalCacheManagerWithConfig(logger *Logger, redisConfig *RedisConfig) *UniversalCacheManager {
	var normalized *RedisConfig
	if redisConfig != nil {
		cp := *redisConfig
		cp.ApplyDefaults()
		normalized = &cp
	}
	key := cacheRegistryKey(redisConfigFingerprint(normalized))

	universalCacheRegistryMu.Lock()
	existing, ok := universalCacheRegistry[key]
	universalCacheRegistryMu.Unlock()
	if ok {
		return existing
	}

	if logger == nil {
		logger = GetSingletonNoOpLogger()
	}
	// Backend construction can block on a Redis ping, so it runs outside the lock.
	ctx, cancel := context.WithCancel(context.Background())
	m := &UniversalCacheManager{
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
	}

	if normalized != nil && normalized.Enabled {
		logger.Infof("Initializing cache manager with Redis backend: %s", normalized.Address)
		initializeCachesWithRedis(m, logger, normalized)
	} else {
		logger.Info("Initializing cache manager with memory-only backend")
		initializeDefaultCaches(m, logger)
	}

	// One consolidated cleanup goroutine per manager instead of one per cache.
	m.startConsolidatedCleanup()

	universalCacheRegistryMu.Lock()
	if winner, exists := universalCacheRegistry[key]; exists {
		universalCacheRegistryMu.Unlock()
		_ = m.Close() // Safe to ignore: discarding the losing duplicate
		return winner
	}
	universalCacheRegistry[key] = m
	size := len(universalCacheRegistry)
	universalCacheRegistryMu.Unlock()

	logRegistryGrowth(logger, key, size)
	return m
}

// cacheRegistryWarnThreshold is the registry size above which each further
// distinct Redis config is logged as a process-lifetime resource cost.
const cacheRegistryWarnThreshold = 8

// registryLogID shortens a registry key for logs.
func registryLogID(key string) string {
	if len(key) > 8 {
		return key[:8]
	}
	return key
}

// logRegistryGrowth reports a new registry entry.
func logRegistryGrowth(logger *Logger, key string, size int) {
	logger.Infof("Cache manager registered: fingerprint=%s registrySize=%d", registryLogID(key), size)
	if size > cacheRegistryWarnThreshold {
		logger.Warnf("Cache manager registry holds %d entries (threshold %d): each distinct Redis config keeps a connection pool and cleanup goroutine while an instance uses it", size, cacheRegistryWarnThreshold)
	}
}

// logRegistryShrink reports an idle manager that was closed.
func logRegistryShrink(logger *Logger, key string, size int) {
	if logger == nil {
		return
	}
	logger.Infof("Cache manager closed after its last instance: fingerprint=%s registrySize=%d", registryLogID(key), size)
}

// closeAllUniversalCacheManagers empties both registries atomically, then
// closes every manager outside the locks.
func closeAllUniversalCacheManagers() error {
	managers := drainCacheRegistries()
	var firstErr error
	for i := 0; i < len(managers); i++ {
		if err := managers[i].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// drainCacheRegistries snapshots and clears both registries under both locks
// (cacheManagerRegistryMu first) so no lookup observes a cleared-but-open manager.
func drainCacheRegistries() []*UniversalCacheManager {
	cacheManagerRegistryMu.Lock()
	universalCacheRegistryMu.Lock()
	managers := make([]*UniversalCacheManager, 0, len(universalCacheRegistry))
	for _, m := range universalCacheRegistry {
		managers = append(managers, m)
	}
	universalCacheRegistry = map[string]*UniversalCacheManager{}
	cacheManagerRegistry = map[string]*CacheManager{}
	for _, idle := range cacheManagerIdle {
		idle.timer.Stop()
	}
	cacheManagerIdle = map[string]*idleClose{}
	cacheManagerRefs = map[string]int{}
	universalCacheRegistryMu.Unlock()
	cacheManagerRegistryMu.Unlock()
	return managers
}

// maxRevocationMarkers bounds each revocation store. Entries are small and
// allocated on use.
const maxRevocationMarkers = 50000

// newBlacklistCacheConfig returns the UniversalCacheConfig used for the
// shared token-blacklist cache. It MUST keep a CacheType distinct from
// the token cache's CacheTypeToken: prefixKey composes the backend key
// from c.config.Type, so a shared type would put blacklist and token
// entries for the same raw token string in the same (e.g. Redis)
// namespace — both rejecting valid claims-cached tokens as blacklisted
// and letting token caching clobber a real blacklist marker (R128).
func newBlacklistCacheConfig(logger *Logger) UniversalCacheConfig {
	return UniversalCacheConfig{
		Type:             CacheTypeBlacklist,
		MaxSize:          maxRevocationMarkers,
		RetainUnexpired:  true,
		DefaultTTL:       24 * time.Hour,
		Logger:           logger,
		SkipAutoCleanup:  true, // Managed cleanup
		MonotonicMarkers: true, // revocation markers are never stale (FIX-04)
		HashKeys:         true,
	}
}

// initializeDefaultCaches initializes caches with memory-only backends
func initializeDefaultCaches(manager *UniversalCacheManager, logger *Logger) {
	// Initialize token cache - CRITICAL FIX: Reduced from 5000 to 1000
	manager.tokenCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,
		MaxSize:         1000,            // CRITICAL FIX: Reduced from 5000 to 1000 items
		MaxMemoryBytes:  5 * 1024 * 1024, // CRITICAL FIX: Added 5MB memory limit
		DefaultTTL:      1 * time.Hour,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize blacklist cache. Distinct CacheType so its (possibly
	// shared-backend) "blacklist:" namespace can never collide with the
	// token cache's "token:" namespace for the same raw token string; a
	// collision would both reject valid claims-cached tokens as blacklisted
	// and let token caching clobber a real blacklist marker (R128).
	manager.blacklistCache = NewUniversalCache(newBlacklistCacheConfig(logger))

	// Initialize metadata cache with grace periods
	manager.metadataCache = NewUniversalCache(UniversalCacheConfig{
		Type:       CacheTypeMetadata,
		MaxSize:    100,
		DefaultTTL: 1 * time.Hour,
		MetadataConfig: &MetadataCacheConfig{
			GracePeriod:                    5 * time.Minute,
			ExtendedGracePeriod:            15 * time.Minute,
			MaxGracePeriod:                 30 * time.Minute,
			SecurityCriticalMaxGracePeriod: 15 * time.Minute,
			SecurityCriticalFields: []string{
				"jwks_uri",
				"token_endpoint",
				"authorization_endpoint",
				"issuer",
			},
		},
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize JWK cache
	manager.jwkCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeJWK,
		MaxSize:         200,
		DefaultTTL:      1 * time.Hour,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize session cache - CRITICAL FIX: Reduced from 10000 to 2000
	manager.sessionCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeSession,
		MaxSize:         2000,            // CRITICAL FIX: Reduced from 10000 to 2000 items
		MaxMemoryBytes:  5 * 1024 * 1024, // CRITICAL FIX: Added 5MB memory limit
		DefaultTTL:      30 * time.Minute,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize introspection cache for OAuth 2.0 Token Introspection (RFC 7662)
	// Uses its own CacheType so its Redis namespace differs from the blacklist
	// (both in CacheTypeToken): with a shared Redis backend an opaque token is keyed
	// by its raw value in both caches, so sharing the "token:" prefix let an
	// introspection write clobber a same-token blacklist marker (revoked opaque
	// token could be re-accepted) across replicas. See R114.
	manager.introspectionCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeIntrospection,
		MaxSize:         1000,            // Cache up to 1000 introspection results
		DefaultTTL:      5 * time.Minute, // Short TTL for security (introspect frequently)
		Logger:          logger,
		HashKeys:        true,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize token type cache for performance optimization
	manager.tokenTypeCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,  // Use token cache type for token type detection
		MaxSize:         2000,            // Cache up to 2000 token type detections
		DefaultTTL:      5 * time.Minute, // 5 minute TTL for token type detection
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize session invalidation cache for backchannel/front-channel logout
	// This cache stores invalidated session IDs and subjects to revoke sessions
	manager.sessionInvalidationCache = NewUniversalCache(UniversalCacheConfig{
		Type:             CacheTypeSession,
		MaxSize:          maxRevocationMarkers,
		RetainUnexpired:  true,
		DefaultTTL:       25 * time.Hour, // Slightly longer than session max age (24h)
		Logger:           logger,
		SkipAutoCleanup:  true, // Managed cleanup
		MonotonicMarkers: true, // a failed Set must not Delete an existing invalidation marker (FIX-04)
	})

	// Refresh-result cache: short-lived store keyed by sha256(refreshToken).
	// In Redis-backed mode this gives cross-replica dedup of refresh grants;
	// in memory-only mode it's effectively redundant with RefreshCoordinator
	// but safe and cheap to keep.
	manager.refreshResultCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,
		MaxSize:         1000,
		DefaultTTL:      5 * time.Second,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})
}

// initializeCachesWithRedis initializes caches with Redis/Hybrid backends based on configuration
func initializeCachesWithRedis(manager *UniversalCacheManager, logger *Logger, redisConfig *RedisConfig) {
	// Apply defaults to Redis config
	redisConfig.ApplyDefaults()

	// Create Redis backend
	redisBackendConfig := &backends.Config{
		Type:          backends.BackendTypeRedis,
		RedisAddr:     redisConfig.Address,
		RedisPassword: redisConfig.Password,
		RedisDB:       redisConfig.DB,
		RedisPrefix:   redisConfig.KeyPrefix,
		PoolSize:      redisConfig.PoolSize,
		EnableMetrics: true,
		EnableTLS:     redisConfig.EnableTLS,
		TLSSkipVerify: redisConfig.TLSSkipVerify,
	}

	// Use concrete type to avoid Yaegi reflection issues with interface assignment
	// The concrete type will be automatically converted to interface when needed
	baseBackend, err := backends.NewRedisBackend(redisBackendConfig)
	if err != nil {
		logger.Errorf("Failed to create Redis backend: %v. Falling back to memory-only mode.", err)
		initializeDefaultCaches(manager, logger)
		return
	}

	// Build the backend with optional wrappers
	var redisBackend backends.CacheBackend = baseBackend

	// Wrap with circuit breaker if enabled
	if redisConfig.EnableCircuitBreaker {
		cbConfig := resilience.DefaultCircuitBreakerConfig()
		cbConfig.MaxFailures = redisConfig.CircuitBreakerThreshold
		cbConfig.Timeout = time.Duration(redisConfig.CircuitBreakerTimeout) * time.Second
		cbConfig.OnStateChange = func(from, to resilience.State) {
			logger.Infof("Circuit breaker state changed from %s to %s", from, to)
		}

		redisBackend = resilience.NewCircuitBreakerBackend(redisBackend, cbConfig)
		logger.Info("Redis backend wrapped with circuit breaker")
	}

	// Wrap with health checker if enabled
	if redisConfig.EnableHealthCheck {
		hcConfig := &resilience.HealthCheckConfig{
			CheckInterval:      time.Duration(redisConfig.HealthCheckInterval) * time.Second,
			Timeout:            5 * time.Second,
			HealthyThreshold:   2,
			UnhealthyThreshold: 3,
			OnStatusChange: func(from, to resilience.HealthStatus) {
				logger.Infof("Redis backend health status changed from %s to %s", from, to)
			},
		}

		redisBackend = resilience.NewHealthCheckBackend(redisBackend, hcConfig)
		logger.Info("Redis backend wrapped with health checker")
	}

	// Store the fully-wrapped shared backend in the manager so it can be closed properly
	manager.sharedBackend = redisBackend

	// Decide which backend to use based on cache mode
	var createBackend func(cacheType CacheType) backends.CacheBackend

	switch redisConfig.CacheMode {
	case "redis":
		// Redis-only mode
		createBackend = func(cacheType CacheType) backends.CacheBackend {
			return redisBackend
		}
		logger.Info("Using Redis-only cache backend")

	case "hybrid":
		// Hybrid mode is not currently supported due to interface incompatibilities
		// Fall back to Redis-only mode
		logger.Info("Hybrid mode not currently supported, using Redis-only mode")
		createBackend = func(cacheType CacheType) backends.CacheBackend {
			return redisBackend
		}

	default:
		// Memory-only mode (fallback)
		logger.Infof("Invalid cache mode: %s. Using memory-only mode.", redisConfig.CacheMode)
		initializeDefaultCaches(manager, logger)
		return
	}

	// Verified claims stay in memory: whoever can write to Redis could
	// otherwise plant a verdict and skip signature verification.
	manager.tokenCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,
		MaxSize:         1000,
		MaxMemoryBytes:  5 * 1024 * 1024,
		DefaultTTL:      1 * time.Hour,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Initialize blacklist cache (CRITICAL - must be consistent across replicas).
	// Distinct CacheType so its "blacklist:" Redis namespace can't collide with
	// the token cache's "token:" namespace for the same raw token (R128); a
	// shared prefix would reject valid claims-cached tokens as blacklisted or
	// let token caching clobber a real blacklist marker.
	manager.blacklistCache = NewUniversalCacheWithBackend(
		newBlacklistCacheConfig(logger),
		createBackend("blacklist"),
	)

	// Provider metadata stays in memory: it names the JWKS and token
	// endpoints, so a planted entry would redirect both.
	manager.metadataCache = NewUniversalCache(
		UniversalCacheConfig{
			Type:       CacheTypeMetadata,
			MaxSize:    100,
			DefaultTTL: 1 * time.Hour,
			MetadataConfig: &MetadataCacheConfig{
				GracePeriod:                    5 * time.Minute,
				ExtendedGracePeriod:            15 * time.Minute,
				MaxGracePeriod:                 30 * time.Minute,
				SecurityCriticalMaxGracePeriod: 15 * time.Minute,
				SecurityCriticalFields: []string{
					"jwks_uri",
					"token_endpoint",
					"authorization_endpoint",
					"issuer",
				},
			},
			Logger:          logger,
			SkipAutoCleanup: true, // Managed cleanup
		},
	)

	// Initialize JWK cache
	manager.jwkCache = NewUniversalCacheWithBackend(
		UniversalCacheConfig{
			Type:            CacheTypeJWK,
			MaxSize:         200,
			DefaultTTL:      1 * time.Hour,
			Logger:          logger,
			SkipAutoCleanup: true, // Managed cleanup
		},
		createBackend(CacheTypeJWK),
	)

	// Session cache stays memory-only (high volume, local state)
	manager.sessionCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeSession,
		MaxSize:         2000,
		MaxMemoryBytes:  5 * 1024 * 1024,
		DefaultTTL:      30 * time.Minute,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Introspection cache uses backend for sharing results. Distinct CacheType
	// so its Redis "introspection:" namespace can't collide with the blacklist's
	// "token:" namespace for the same raw opaque token (R114).
	manager.introspectionCache = NewUniversalCacheWithBackend(
		UniversalCacheConfig{
			Type:            CacheTypeIntrospection,
			MaxSize:         1000,
			DefaultTTL:      5 * time.Minute,
			Logger:          logger,
			HashKeys:        true,
			SkipAutoCleanup: true, // Managed cleanup
		},
		createBackend(CacheTypeIntrospection),
	)

	// Token type cache stays memory-only (local optimization)
	manager.tokenTypeCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,
		MaxSize:         2000,
		DefaultTTL:      5 * time.Minute,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// DCR credentials cache - CRITICAL for distributed DCR across multiple nodes
	// Uses Redis backend to share client credentials across all Traefik replicas
	manager.dcrCredentialsCache = NewUniversalCacheWithBackend(
		UniversalCacheConfig{
			Type:            CacheTypeGeneral,
			MaxSize:         100,                 // Few providers expected
			DefaultTTL:      30 * 24 * time.Hour, // 30 days default (credentials are long-lived)
			Logger:          logger,
			SkipAutoCleanup: true, // Managed cleanup
		},
		createBackend("dcr"),
	)

	// Session invalidation cache - CRITICAL for distributed backchannel/front-channel logout
	// Uses Redis backend to share session invalidations across all Traefik replicas
	manager.sessionInvalidationCache = NewUniversalCacheWithBackend(
		UniversalCacheConfig{
			Type:             CacheTypeSession,
			MaxSize:          maxRevocationMarkers,
			RetainUnexpired:  true,
			DefaultTTL:       25 * time.Hour, // Slightly longer than session max age (24h)
			Logger:           logger,
			SkipAutoCleanup:  true, // Managed cleanup
			MonotonicMarkers: true, // a failed Set must not Delete an existing invalidation marker (FIX-04)
		},
		createBackend("session_invalidation"),
	)

	// Refresh-result cache - shared via Redis so concurrent refreshes across
	// Traefik replicas can dedup their grants. The 5s TTL is long enough for
	// peers to observe a recent refresh and short enough that a stale entry
	// can't be replayed against a now-rotated refresh token.
	manager.refreshResultCache = NewUniversalCacheWithBackend(
		UniversalCacheConfig{
			Type:            CacheTypeToken,
			MaxSize:         1000,
			DefaultTTL:      5 * time.Second,
			Logger:          logger,
			SkipAutoCleanup: true, // Managed cleanup
		},
		createBackend("refresh_result"),
	)

	logger.Infof("Cache manager initialized with %s backend configuration", redisConfig.CacheMode)
}

// startConsolidatedCleanup starts a single cleanup goroutine for all caches
// This reduces goroutine count from 7 to 1 and consolidates cleanup operations
func (m *UniversalCacheManager) startConsolidatedCleanup() {
	m.mu.Lock()
	if m.cleanupStarted {
		m.mu.Unlock()
		return
	}
	m.cleanupStarted = true
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()

		// Use 5-minute interval for consolidated cleanup
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-m.ctx.Done():
				return
			case <-ticker.C:
				m.performConsolidatedCleanup()
			}
		}
	}()

	m.logger.Info("UniversalCacheManager: Started consolidated cleanup routine for all caches")
}

// performConsolidatedCleanup runs cleanup on all caches in sequence
// This is more efficient than parallel cleanup as it reduces lock contention
func (m *UniversalCacheManager) performConsolidatedCleanup() {
	m.mu.RLock()
	caches := []*UniversalCache{
		m.tokenCache,
		m.blacklistCache,
		m.metadataCache,
		m.jwkCache,
		m.sessionCache,
		m.introspectionCache,
		m.tokenTypeCache,
		m.dcrCredentialsCache,
		m.sessionInvalidationCache,
		m.refreshResultCache,
	}
	m.mu.RUnlock()

	for _, cache := range caches {
		if cache != nil {
			// Each cache.Cleanup() is self-contained and handles its own locking
			cache.Cleanup()
		}
	}

	m.logger.Debugf("UniversalCacheManager: Consolidated cleanup completed for all caches")
}

// GetTokenCache returns the token cache
func (m *UniversalCacheManager) GetTokenCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tokenCache
}

// GetBlacklistCache returns the blacklist cache
func (m *UniversalCacheManager) GetBlacklistCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.blacklistCache
}

// GetMetadataCache returns the metadata cache
func (m *UniversalCacheManager) GetMetadataCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.metadataCache
}

// GetJWKCache returns the JWK cache
func (m *UniversalCacheManager) GetJWKCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.jwkCache
}

// GetIntrospectionCache returns the token introspection cache
func (m *UniversalCacheManager) GetIntrospectionCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.introspectionCache
}

// GetTokenTypeCache returns the token type detection cache
func (m *UniversalCacheManager) GetTokenTypeCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tokenTypeCache
}

// GetSessionInvalidationCache returns the session invalidation cache for backchannel/front-channel logout
func (m *UniversalCacheManager) GetSessionInvalidationCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessionInvalidationCache
}

// GetRefreshResultCache returns the short-lived refresh-result cache used to
// coalesce refresh-token grants across Traefik replicas.
func (m *UniversalCacheManager) GetRefreshResultCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.refreshResultCache
}

// GetDCRCredentialsCache returns the DCR credentials cache for distributed storage
func (m *UniversalCacheManager) GetDCRCredentialsCache() *UniversalCache {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dcrCredentialsCache
}

// Close shuts down all caches and the consolidated cleanup routine
func (m *UniversalCacheManager) Close() error {
	// Stop the consolidated cleanup routine first
	if m.cancel != nil {
		m.cancel()
	}

	// Wait for cleanup routine to finish
	m.wg.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()

	// Close all caches first (they won't close the shared backend)
	for _, cache := range []*UniversalCache{
		m.tokenCache, m.blacklistCache, m.metadataCache, m.jwkCache, m.sessionCache, m.introspectionCache, m.tokenTypeCache, m.dcrCredentialsCache, m.sessionInvalidationCache, m.refreshResultCache,
	} {
		if cache != nil {
			_ = cache.Close() // Safe to ignore: best effort cache cleanup
		}
	}

	// Now close the shared backend if present
	if m.sharedBackend != nil {
		if err := m.sharedBackend.Close(); err != nil {
			m.logger.Infof("Failed to close shared cache backend: %v", err)
		} else {
			m.logger.Info("UniversalCacheManager: Closed shared backend")
		}
	}

	m.cleanupStarted = false
	m.logger.Info("UniversalCacheManager: Closed all caches and cleanup routine")
	return nil
}

// ResetUniversalCacheManagerForTesting closes and clears every registered cache
// manager. Test code only.
func ResetUniversalCacheManagerForTesting() {
	_ = closeAllUniversalCacheManagers() // Safe to ignore: test cleanup best effort
}
