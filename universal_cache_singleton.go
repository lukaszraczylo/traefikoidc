package traefikoidc

import (
	"context"
	"sync"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/resilience"
)

// UniversalCacheManager owns all caches and one cleanup goroutine.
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
	// Outside the lock: backend construction can block on a Redis ping.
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

// newBlacklistCacheConfig: the CacheType must differ from the token cache's, as
// it names the Redis namespace; sharing it would blacklist cached tokens or
// overwrite markers.
func newBlacklistCacheConfig(logger *Logger) UniversalCacheConfig {
	return UniversalCacheConfig{
		Type:             CacheTypeBlacklist,
		MaxSize:          maxRevocationMarkers,
		RetainUnexpired:  true,
		DefaultTTL:       24 * time.Hour,
		Logger:           logger,
		SkipAutoCleanup:  true, // Managed cleanup
		MonotonicMarkers: true, // revocation markers are never stale
		HashKeys:         true,
	}
}

// initializeDefaultCaches initializes caches with memory-only backends
func initializeDefaultCaches(manager *UniversalCacheManager, logger *Logger) {
	manager.tokenCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,
		MaxSize:         1000,
		MaxMemoryBytes:  5 * 1024 * 1024,
		DefaultTTL:      1 * time.Hour,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Own namespace, see newBlacklistCacheConfig.
	manager.blacklistCache = NewUniversalCache(newBlacklistCacheConfig(logger))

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

	manager.jwkCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeJWK,
		MaxSize:         200,
		DefaultTTL:      1 * time.Hour,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	manager.sessionCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeSession,
		MaxSize:         2000,
		MaxMemoryBytes:  5 * 1024 * 1024,
		DefaultTTL:      30 * time.Minute,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Own CacheType: with a shared backend an introspection entry would overwrite the
	// blacklist marker of the same opaque token.
	manager.introspectionCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeIntrospection,
		MaxSize:         1000,            // Cache up to 1000 introspection results
		DefaultTTL:      5 * time.Minute, // Short TTL for security (introspect frequently)
		Logger:          logger,
		HashKeys:        true,
		SkipAutoCleanup: true, // Managed cleanup
	})

	manager.tokenTypeCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,  // Use token cache type for token type detection
		MaxSize:         2000,            // Cache up to 2000 token type detections
		DefaultTTL:      5 * time.Minute, // 5 minute TTL for token type detection
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Invalidated session IDs and subjects (back- and front-channel logout).
	manager.sessionInvalidationCache = NewUniversalCache(UniversalCacheConfig{
		Type:             CacheTypeSession,
		MaxSize:          maxRevocationMarkers,
		RetainUnexpired:  true,
		DefaultTTL:       25 * time.Hour, // Slightly longer than session max age (24h)
		Logger:           logger,
		SkipAutoCleanup:  true, // Managed cleanup
		MonotonicMarkers: true, // a failed Set must not Delete an existing invalidation marker
	})

	// Refresh results keyed by sha256(refreshToken), for dedup across replicas.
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
	redisConfig.ApplyDefaults()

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

	// Concrete type: avoids a Yaegi interface assignment problem.
	baseBackend, err := backends.NewRedisBackend(redisBackendConfig)
	if err != nil {
		logger.Errorf("Failed to create Redis backend: %v. Falling back to memory-only mode.", err)
		initializeDefaultCaches(manager, logger)
		return
	}

	var redisBackend backends.CacheBackend = baseBackend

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

	manager.sharedBackend = redisBackend

	var createBackend func(cacheType CacheType) backends.CacheBackend

	switch redisConfig.CacheMode {
	case "redis":
		createBackend = func(cacheType CacheType) backends.CacheBackend {
			return redisBackend
		}
		logger.Info("Using Redis-only cache backend")

	case "hybrid":
		// Hybrid mode is not supported.
		logger.Info("Hybrid mode not currently supported, using Redis-only mode")
		createBackend = func(cacheType CacheType) backends.CacheBackend {
			return redisBackend
		}

	default:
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

	// Blacklist: must agree across replicas; own namespace.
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

	// Sessions stay local.
	manager.sessionCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeSession,
		MaxSize:         2000,
		MaxMemoryBytes:  5 * 1024 * 1024,
		DefaultTTL:      30 * time.Minute,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// Own namespace, see the memory-only setup.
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

	// Local only.
	manager.tokenTypeCache = NewUniversalCache(UniversalCacheConfig{
		Type:            CacheTypeToken,
		MaxSize:         2000,
		DefaultTTL:      5 * time.Minute,
		Logger:          logger,
		SkipAutoCleanup: true, // Managed cleanup
	})

	// DCR credentials are shared by all replicas.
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

	// Logout invalidations are shared by all replicas.
	manager.sessionInvalidationCache = NewUniversalCacheWithBackend(
		UniversalCacheConfig{
			Type:             CacheTypeSession,
			MaxSize:          maxRevocationMarkers,
			RetainUnexpired:  true,
			DefaultTTL:       25 * time.Hour, // Slightly longer than session max age (24h)
			Logger:           logger,
			SkipAutoCleanup:  true, // Managed cleanup
			MonotonicMarkers: true, // a failed Set must not Delete an existing invalidation marker
		},
		createBackend("session_invalidation"),
	)

	// Refresh results shared by replicas. The short TTL stops replay against a rotated
	// refresh token.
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

// performConsolidatedCleanup cleans all caches in sequence.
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
	if m.cancel != nil {
		m.cancel()
	}

	m.wg.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()

	// The caches do not close the shared backend.
	for _, cache := range []*UniversalCache{
		m.tokenCache, m.blacklistCache, m.metadataCache, m.jwkCache, m.sessionCache, m.introspectionCache, m.tokenTypeCache, m.dcrCredentialsCache, m.sessionInvalidationCache, m.refreshResultCache,
	} {
		if cache != nil {
			_ = cache.Close() // Safe to ignore: best effort cache cleanup
		}
	}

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
