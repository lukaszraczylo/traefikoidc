package traefikoidc

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CacheManager manages all caching components using the universal cache
type CacheManager struct {
	manager *UniversalCacheManager
	mu      sync.RWMutex
}

// Lock order: cacheManagerRegistryMu, then universalCacheRegistryMu. Never
// call a manager's Close while holding either.
var (
	cacheManagerRegistry   = map[string]*CacheManager{}
	cacheManagerRefs       = map[string]int{}
	cacheManagerIdle       = map[string]*idleClose{}
	cacheManagerRegistryMu sync.Mutex
)

// cacheManagerIdleGrace delays closing a Redis manager after its last
// instance releases it. Traefik cancels the old instances before it builds
// the new ones on a reload, and old handlers can still serve requests in
// flight. A request that reaches a closed manager does not panic, but its
// cache reads miss. Tests shorten it.
var cacheManagerIdleGrace = 5 * time.Minute

// GetGlobalCacheManager returns the CacheManager for the default in-memory backend.
//
// Deprecated: Use GetGlobalCacheManagerWithConfig instead.
func GetGlobalCacheManager(wg *sync.WaitGroup) *CacheManager {
	return GetGlobalCacheManagerWithConfig(wg, nil)
}

// GetGlobalCacheManagerWithConfig returns the CacheManager for the backend the
// config selects. Instances with an identical normalized Redis config share one
// manager; a different Redis server, DB, prefix or credential gets its own so
// routes never read or write another route's keyspace. The caller holds no
// reference, so use acquireCacheManager for a Redis manager that must stay open.
func GetGlobalCacheManagerWithConfig(wg *sync.WaitGroup, config *Config) *CacheManager {
	cm, _ := lookupCacheManager(config, false)
	return cm
}

// acquireCacheManager returns the manager for config and a release func that
// is safe to call more than once. A Redis manager closes cacheManagerIdleGrace
// after its last release. The in-memory manager is never closed, because
// callers outside plugin instances hold it without a reference.
func acquireCacheManager(config *Config) (*CacheManager, func()) {
	cm, key := lookupCacheManager(config, true)
	if key == "" {
		return cm, func() {}
	}
	var once sync.Once
	return cm, func() {
		once.Do(func() { releaseCacheManager(key, cm) })
	}
}

// lookupCacheManager returns the manager for config. With retain, a Redis
// manager gains a reference and its key is returned. The key is "" when
// nothing was retained: retain is false, the manager is the in-memory one,
// or concurrent drains kept it from being published.
func lookupCacheManager(config *Config, retain bool) (*CacheManager, string) {
	var redisConfig *RedisConfig
	var logger *Logger

	if config != nil {
		logger = NewLogger(config.LogLevel)

		if config.Redis == nil {
			config.Redis = &RedisConfig{}
		}

		// Env vars are optional overrides, applied before defaults.
		config.Redis.ApplyEnvFallbacks()
		config.Redis.ApplyDefaults()

		redisConfig = config.Redis
	}

	key := cacheRegistryKey(redisConfigFingerprint(redisConfig))
	counted := retain && key != defaultCacheRegistryKey
	refKey := ""
	if counted {
		refKey = key
	}

	var built *CacheManager
	for attempt := 0; attempt < cacheManagerPublishAttempts; attempt++ {
		cacheManagerRegistryMu.Lock()
		cm, ok := cacheManagerRegistry[key]
		if ok && counted {
			retainCacheManagerLocked(key)
		}
		cacheManagerRegistryMu.Unlock()
		if ok {
			return cm, refKey
		}

		// Backend construction can block on a Redis ping, so it runs outside the lock.
		built = &CacheManager{
			manager: GetUniversalCacheManagerWithConfig(logger, redisConfig),
		}
		if winner, published := publishCacheManager(key, built, counted); published {
			return winner, refKey
		}
	}
	if logger != nil {
		logger.Warnf("Cache manager not published after %d attempts: this instance uses an unshared manager that closes only at restart", cacheManagerPublishAttempts)
	}
	return built, ""
}

// cacheManagerPublishAttempts bounds the retries when a concurrent drain
// closes the universal manager between its creation and publication.
const cacheManagerPublishAttempts = 3

// publishCacheManager registers built under key unless another caller won,
// and refuses when a drain already removed built's universal manager, so the
// registry never hands out a closed manager. With retain, the returned
// manager gains a reference under the same lock. Lock order matches
// drainCacheRegistries.
func publishCacheManager(key string, built *CacheManager, retain bool) (*CacheManager, bool) {
	cacheManagerRegistryMu.Lock()
	defer cacheManagerRegistryMu.Unlock()
	if winner, exists := cacheManagerRegistry[key]; exists {
		if retain {
			retainCacheManagerLocked(key)
		}
		return winner, true
	}
	universalCacheRegistryMu.Lock()
	_, live := universalRegistryKeyLocked(built.manager)
	universalCacheRegistryMu.Unlock()
	if !live {
		return nil, false
	}
	cacheManagerRegistry[key] = built
	if retain {
		retainCacheManagerLocked(key)
	}
	return built, true
}

// retainCacheManagerLocked adds a reference and cancels a pending idle close.
// The caller holds cacheManagerRegistryMu.
func retainCacheManagerLocked(key string) {
	cacheManagerRefs[key]++
	if idle := cacheManagerIdle[key]; idle != nil {
		idle.timer.Stop()
		delete(cacheManagerIdle, key)
	}
}

// releaseCacheManager drops a reference and, at zero, schedules the close.
func releaseCacheManager(key string, cm *CacheManager) {
	cacheManagerRegistryMu.Lock()
	defer cacheManagerRegistryMu.Unlock()
	if cacheManagerRegistry[key] != cm {
		return // drained or replaced since it was acquired
	}
	cacheManagerRefs[key]--
	if cacheManagerRefs[key] > 0 {
		return
	}
	delete(cacheManagerRefs, key)
	if old := cacheManagerIdle[key]; old != nil {
		old.timer.Stop()
	}
	idle := &idleClose{}
	idle.timer = time.AfterFunc(cacheManagerIdleGrace, func() {
		closeIdleCacheManager(key, cm, idle)
	})
	cacheManagerIdle[key] = idle
}

// universalRegistryKeyLocked finds m in the universal registry by identity.
// The caller holds universalCacheRegistryMu.
func universalRegistryKeyLocked(m *UniversalCacheManager) (string, bool) {
	for k, v := range universalCacheRegistry {
		if v == m {
			return k, true
		}
	}
	return "", false
}

// idleClose identifies one pending close. The callback compares the pointer
// only, so it never reads timer, which is set after the timer starts.
type idleClose struct {
	timer *time.Timer
}

// closeIdleCacheManager closes cm if idle is still its pending close and no
// instance took a reference meanwhile.
func closeIdleCacheManager(key string, cm *CacheManager, idle *idleClose) {
	cacheManagerRegistryMu.Lock()
	if cacheManagerIdle[key] != idle || cacheManagerRefs[key] > 0 || cacheManagerRegistry[key] != cm {
		cacheManagerRegistryMu.Unlock()
		return
	}
	delete(cacheManagerIdle, key)
	delete(cacheManagerRegistry, key)
	universalCacheRegistryMu.Lock()
	if k, ok := universalRegistryKeyLocked(cm.manager); ok {
		delete(universalCacheRegistry, k)
	}
	size := len(universalCacheRegistry)
	universalCacheRegistryMu.Unlock()
	cacheManagerRegistryMu.Unlock()

	_ = cm.Close() // Safe to ignore: UniversalCacheManager.Close always returns nil
	logRegistryShrink(cm.manager.logger, key, size)
}

// redisFingerprint returns a stable identifier for an explicitly-enabled Redis
// backend, or "" when Redis is not enabled.
func redisFingerprint(config *Config) string {
	if config == nil {
		return ""
	}
	return redisConfigFingerprint(config.Redis)
}

// redisConfigFingerprint hashes every field that selects the server, keyspace,
// credentials, transport or resilience behavior, so the digest never exposes the
// password. It returns "" when Redis is nil or disabled.
func redisConfigFingerprint(rc *RedisConfig) string {
	if rc == nil || !rc.Enabled {
		return ""
	}
	pw := sha256.Sum256([]byte(rc.Password))
	parts := []string{
		rc.Address,
		strconv.Itoa(rc.DB),
		rc.KeyPrefix,
		hex.EncodeToString(pw[:]),
		strconv.FormatBool(rc.EnableTLS),
		strconv.FormatBool(rc.TLSSkipVerify),
		rc.CacheMode,
		strconv.Itoa(rc.PoolSize),
		strconv.Itoa(rc.ConnectTimeout),
		strconv.Itoa(rc.ReadTimeout),
		strconv.Itoa(rc.WriteTimeout),
		strconv.FormatBool(rc.EnableCircuitBreaker),
		strconv.Itoa(rc.CircuitBreakerThreshold),
		strconv.Itoa(rc.CircuitBreakerTimeout),
		strconv.FormatBool(rc.EnableHealthCheck),
		strconv.Itoa(rc.HealthCheckInterval),
		strconv.Itoa(rc.HybridL1Size),
		strconv.FormatInt(rc.HybridL1MemoryMB, 10),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// defaultCacheRegistryKey keys the shared in-memory entry.
const defaultCacheRegistryKey = "memory"

// cacheRegistryKey keys both registries, so a CacheManager and the
// UniversalCacheManager it wraps always share one entry per Redis config.
func cacheRegistryKey(fingerprint string) string {
	if fingerprint == "" {
		return defaultCacheRegistryKey
	}
	return fingerprint
}

// GetSharedTokenBlacklist returns the shared token blacklist cache
func (cm *CacheManager) GetSharedTokenBlacklist() CacheInterface {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &CacheInterfaceWrapper{cache: cm.manager.GetBlacklistCache(), managed: true}
}

// GetSharedTokenCache returns the shared token cache
func (cm *CacheManager) GetSharedTokenCache() *TokenCache {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &TokenCache{cache: cm.manager.GetTokenCache()}
}

// GetSharedMetadataCache returns the shared metadata cache
func (cm *CacheManager) GetSharedMetadataCache() *MetadataCache {
	return cm.sharedMetadataCache("")
}

func (cm *CacheManager) sharedMetadataCache(trust string) *MetadataCache {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &MetadataCache{
		trust:  trust,
		cache:  cm.manager.GetMetadataCache(),
		logger: cm.manager.logger,
	}
}

// GetSharedJWKCache returns the shared JWK cache
func (cm *CacheManager) GetSharedJWKCache() JWKCacheInterface {
	return cm.sharedJWKCache("")
}

func (cm *CacheManager) sharedJWKCache(trust string) JWKCacheInterface {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &JWKCache{trust: trust, cache: cm.manager.GetJWKCache(), lastForceRefresh: make(map[string]time.Time)}
}

// GetSharedIntrospectionCache returns the shared token introspection cache
// for caching OAuth 2.0 Token Introspection (RFC 7662) results
func (cm *CacheManager) GetSharedIntrospectionCache() CacheInterface {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &CacheInterfaceWrapper{cache: cm.manager.GetIntrospectionCache(), managed: true}
}

// GetSharedTokenTypeCache returns the shared token type cache
// for caching token type detection results to improve performance
func (cm *CacheManager) GetSharedTokenTypeCache() CacheInterface {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &CacheInterfaceWrapper{cache: cm.manager.GetTokenTypeCache(), managed: true}
}

// GetSharedSessionInvalidationCache returns the shared session invalidation cache
// for backchannel and front-channel logout (IdP-initiated logout)
func (cm *CacheManager) GetSharedSessionInvalidationCache() CacheInterface {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &CacheInterfaceWrapper{cache: cm.manager.GetSessionInvalidationCache(), managed: true}
}

// GetSharedRefreshResultCache returns the short-lived refresh-result cache used
// by the refresh path to coalesce grants across Traefik replicas via Redis.
func (cm *CacheManager) GetSharedRefreshResultCache() CacheInterface {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return &CacheInterfaceWrapper{cache: cm.manager.GetRefreshResultCache(), managed: true}
}

// Close gracefully shuts down all cache components
func (cm *CacheManager) Close() error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.manager.Close()
}

// CleanupGlobalCacheManager closes every registered cache manager and empties
// the registries so later lookups build fresh ones.
func CleanupGlobalCacheManager() error {
	return closeAllUniversalCacheManagers()
}

// CacheInterfaceWrapper wraps UniversalCache to implement CacheInterface
type CacheInterfaceWrapper struct {
	cache   *UniversalCache
	managed bool // If true, cache is managed globally and Close() is a no-op
}

// Set stores a value
func (c *CacheInterfaceWrapper) Set(key string, value interface{}, ttl time.Duration) {
	_ = c.cache.Set(key, value, ttl) // Safe to ignore: cache set failures are non-critical
}

// Get retrieves a value
func (c *CacheInterfaceWrapper) Get(key string) (interface{}, bool) {
	return c.cache.Get(key)
}

// SetIfAbsent atomically stores a value only if the key is not already
// present. See UniversalCache.SetIfAbsent and AtomicSetIfAbsentCache
// (FIX-17).
func (c *CacheInterfaceWrapper) SetIfAbsent(key string, value interface{}, ttl time.Duration) (bool, error) {
	return c.cache.SetIfAbsent(key, value, ttl)
}

// LostBefore reports the cache's last refused entry. See UniversalCache.
func (c *CacheInterfaceWrapper) LostBefore() int64 {
	return c.cache.LostBefore()
}

// AdmitUntrusted reports whether source may write one more marker key.
func (c *CacheInterfaceWrapper) AdmitUntrusted(source, key string, ttl time.Duration) bool {
	return c.cache.untrusted.admit(source, key, ttl, maxFrontchannelMarkersPerSource, maxFrontchannelMarkers)
}

// AdmitLogout reports whether user may hold the records of another logout.
func (c *CacheInterfaceWrapper) AdmitLogout(user, key string, ttl time.Duration) bool {
	return c.cache.logouts.held.admit(user, key, ttl, maxLogoutsPerUser, maxRevocationMarkers)
}

// CutoffTTL returns how long user's cutoff must live.
func (c *CacheInterfaceWrapper) CutoffTTL(user string, ttl time.Duration) time.Duration {
	return c.cache.logouts.cutoffTTL(user, ttl)
}

// ReleaseUntrusted stops counting key against its source.
func (c *CacheInterfaceWrapper) ReleaseUntrusted(key string) {
	c.cache.untrusted.release(key)
}

// Delete removes a key
func (c *CacheInterfaceWrapper) Delete(key string) {
	c.cache.Delete(key)
}

// SetMaxSize updates the max size
func (c *CacheInterfaceWrapper) SetMaxSize(size int) {
	c.cache.SetMaxSize(size)
}

// Cleanup triggers immediate cleanup of expired items
func (c *CacheInterfaceWrapper) Cleanup() {
	c.cache.Cleanup()
}

// Close shuts down the cache if it's not managed globally.
// For managed caches (from UniversalCacheManager), this is a no-op to prevent log flooding
// when multiple plugin instances are closed during Traefik configuration reloads.
func (c *CacheInterfaceWrapper) Close() {
	if c.managed {
		// Cache is managed globally by UniversalCacheManager, so we don't close it here.
		return
	}
	// Standalone cache - close it properly to stop cleanup goroutines
	if c.cache != nil {
		_ = c.cache.Close() // Safe to ignore: closing cache is best-effort during shutdown
	}
}

// Size returns the number of items
func (c *CacheInterfaceWrapper) Size() int {
	return c.cache.Size()
}

// Clear removes all items
func (c *CacheInterfaceWrapper) Clear() {
	c.cache.Clear()
}

// GetStats returns cache statistics
func (c *CacheInterfaceWrapper) GetStats() map[string]interface{} {
	return c.cache.GetMetrics()
}

// SetMaxMemory sets the maximum memory limit
func (c *CacheInterfaceWrapper) SetMaxMemory(bytes int64) {
	c.cache.mu.Lock()
	defer c.cache.mu.Unlock()
	c.cache.config.MaxMemoryBytes = bytes
}
