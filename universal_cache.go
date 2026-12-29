package traefikoidc

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
)

// CacheType defines the type of cache for optimized behavior
type CacheType string

const (
	CacheTypeToken         CacheType = "token"
	CacheTypeBlacklist     CacheType = "blacklist"
	CacheTypeMetadata      CacheType = "metadata"
	CacheTypeIntrospection CacheType = "introspection"
	CacheTypeJWK           CacheType = "jwk"
	CacheTypeSession       CacheType = "session"
	CacheTypeGeneral       CacheType = "general"

	// maxCacheEntrySize bounds one entry, so serialization cannot overflow.
	maxCacheEntrySize = 64 * 1024 * 1024
)

// UniversalCacheConfig provides configuration for the universal cache
type UniversalCacheConfig struct {
	Strategy          CacheStrategy
	Logger            *Logger
	JWKConfig         *JWKCacheConfig
	MetadataConfig    *MetadataCacheConfig
	TokenConfig       *TokenCacheConfig
	Type              CacheType
	DefaultTTL        time.Duration
	CleanupInterval   time.Duration
	MaxMemoryBytes    int64
	MaxSize           int
	EnableAutoCleanup bool
	EnableMemoryLimit bool
	EnableMetrics     bool
	EnableCompression bool
	SkipAutoCleanup   bool

	// MonotonicMarkers: a failed Set must never Delete the backend entry (blacklist,
	// session invalidation). An invalidation timestamp kept this way can be stale; Get
	// covers that through staleBackend.
	MonotonicMarkers bool

	// RetainUnexpired never evicts a live entry for capacity. A full cache
	// drops expired entries and then refuses new keys; see LostBefore.
	RetainUnexpired bool

	// HashKeys stores a digest in place of each key. It is set where keys are
	// raw tokens, so that neither Redis nor memory holds them.
	HashKeys bool
}

// TokenCacheConfig provides token-specific cache configuration
type TokenCacheConfig struct {
	BlacklistTTL        time.Duration
	RefreshTokenTTL     time.Duration
	EnableTokenRotation bool
}

// MetadataCacheConfig provides metadata-specific cache configuration
type MetadataCacheConfig struct {
	SecurityCriticalFields         []string
	GracePeriod                    time.Duration
	ExtendedGracePeriod            time.Duration
	MaxGracePeriod                 time.Duration
	SecurityCriticalMaxGracePeriod time.Duration
}

// JWKCacheConfig provides JWK-specific cache configuration
type JWKCacheConfig struct {
	RefreshInterval time.Duration
	MinRefreshTime  time.Duration
	MaxKeyAge       time.Duration
}

// CacheItem represents a single cache entry
type CacheItem struct {
	ExpiresAt    time.Time
	LastAccessed time.Time
	Value        interface{}
	Metadata     map[string]interface{}
	element      *list.Element
	Key          string
	CacheType    CacheType
	Size         int64
	AccessCount  int64
}

// UniversalCache provides a single, unified cache implementation
// that replaces all other cache types
type UniversalCache struct {
	untrusted     markerQuota
	logouts       logoutQuota
	config        UniversalCacheConfig
	ctx           context.Context
	backend       backends.CacheBackend
	logger        *Logger
	lruList       *list.List
	items         map[string]*CacheItem
	cancel        context.CancelFunc
	cleanupTicker *time.Ticker
	wg            sync.WaitGroup
	currentSize   int64
	currentMemory int64
	hits          int64
	misses        int64
	evictions     int64
	// lostAt and lostUntil record the last entry a RetainUnexpired cache could
	// not keep anywhere. Atomic, so they stay with the other 64-bit counters
	// for alignment on 32-bit hosts.
	lostAt      int64
	lostUntil   int64
	mu          sync.RWMutex
	ownsBackend bool
	lastPurge   time.Time // guarded by mu

	// staleBackend marks keys whose backend entry is older than the local one (the
	// delete after a failed Set was skipped); the value is the mark time. Get prefers
	// the local value while it lives and the mark is younger than
	// backendStaleMarkTTL. Guarded by mu.
	staleBackend map[string]time.Time

	// legacyBlacklistMissUntil remembers keys that missed the legacy namespace, to
	// save a Redis GET per blacklist check. Keys are sha256 digests and the size is
	// capped at MaxSize, as callers control them before signature verification.
	legacyBlacklistMissMu    sync.Mutex
	legacyBlacklistMissUntil map[[sha256.Size]byte]time.Time
}

// NewUniversalCache creates a new universal cache instance
func NewUniversalCache(config UniversalCacheConfig) *UniversalCache {
	return createUniversalCache(config)
}

// NewUniversalCacheWithBackend creates a new universal cache with a specific backend
func NewUniversalCacheWithBackend(config UniversalCacheConfig, cacheBackend backends.CacheBackend) *UniversalCache {
	cache := createUniversalCache(config)
	cache.backend = cacheBackend
	cache.ownsBackend = false // Shared backend, managed externally
	return cache
}

// createUniversalCache is the internal constructor
func createUniversalCache(config UniversalCacheConfig) *UniversalCache {
	applyTypeDefaults(&config)

	if config.MaxSize <= 0 {
		config.MaxSize = 1000
	}
	if config.MaxMemoryBytes <= 0 {
		config.MaxMemoryBytes = 50 * 1024 * 1024 // 50MB default
	}
	if config.DefaultTTL <= 0 {
		config.DefaultTTL = 1 * time.Hour
	}
	if config.CleanupInterval <= 0 {
		config.CleanupInterval = 5 * time.Minute
	}
	if config.Logger == nil {
		config.Logger = GetSingletonNoOpLogger()
	}

	ctx, cancel := context.WithCancel(context.Background())

	cache := &UniversalCache{
		items:        make(map[string]*CacheItem),
		lruList:      list.New(),
		config:       config,
		logger:       config.Logger,
		ctx:          ctx,
		cancel:       cancel,
		staleBackend: make(map[string]time.Time),

		legacyBlacklistMissUntil: make(map[[sha256.Size]byte]time.Time),
	}

	// UniversalCacheManager cleans up instead when SkipAutoCleanup is set.
	if !config.SkipAutoCleanup {
		cache.startCleanup()
	}

	return cache
}

// applyTypeDefaults applies type-specific default configurations
func applyTypeDefaults(config *UniversalCacheConfig) {
	switch config.Type {
	case CacheTypeToken:
		if config.TokenConfig == nil {
			config.TokenConfig = &TokenCacheConfig{
				BlacklistTTL:        24 * time.Hour,
				RefreshTokenTTL:     7 * 24 * time.Hour,
				EnableTokenRotation: true,
			}
		}
		if config.MaxSize == 0 {
			config.MaxSize = 5000 // Tokens need more entries
		}

	case CacheTypeMetadata:
		if config.MetadataConfig == nil {
			config.MetadataConfig = &MetadataCacheConfig{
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
			}
		}
		if config.MaxSize == 0 {
			config.MaxSize = 100 // Fewer providers
		}
		if config.DefaultTTL == 0 {
			config.DefaultTTL = 1 * time.Hour
		}

	case CacheTypeJWK:
		if config.JWKConfig == nil {
			config.JWKConfig = &JWKCacheConfig{
				RefreshInterval: 1 * time.Hour,
				MinRefreshTime:  5 * time.Minute,
				MaxKeyAge:       24 * time.Hour,
			}
		}
		if config.MaxSize == 0 {
			config.MaxSize = 200 // Limited number of keys
		}
		if config.DefaultTTL == 0 {
			config.DefaultTTL = 1 * time.Hour
		}

	case CacheTypeSession:
		if config.MaxSize == 0 {
			config.MaxSize = 10000 // Many concurrent sessions
		}
		if config.DefaultTTL == 0 {
			config.DefaultTTL = 30 * time.Minute
		}

	default:
	}
}

// storeKey is the name an entry for key is held under.
func (c *UniversalCache) storeKey(key string) string {
	if !c.config.HashKeys {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return "h:" + hex.EncodeToString(sum[:])
}

// Set stores a value in the cache
func (c *UniversalCache) Set(key string, value interface{}, ttl time.Duration) error {
	key = c.storeKey(key)
	// Only a zero ttl means the default; negative means already expired.
	if ttl == 0 {
		ttl = c.config.DefaultTTL
	}

	stored := false

	if c.backend != nil {
		data, err := c.serialize(value)
		if err != nil {
			c.logger.Errorf("Failed to serialize value for key %s: %v", key, err)
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		if err := c.backend.Set(ctx, c.prefixKey(key), data, ttl); err != nil {
			c.logger.Infof("Backend set error for key %s: %v", key, err)
			// Delete the older backend entry so Get does not restore it over this write.
			// Exceptions: a timeout (the write may have landed) and MonotonicMarkers caches
			// (another replica may need the marker). Either way mark the key backend-stale.
			if !c.config.MonotonicMarkers && !isTimeoutOrDeadlineError(err) {
				dctx, dcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				if _, derr := c.backend.Delete(dctx, c.prefixKey(key)); derr != nil {
					c.logger.Debugf("Backend delete after failed set for key %s: %v", key, derr)
				}
				dcancel()
			} else {
				c.markBackendStale(key)
			}
		} else {
			stored = true
			c.clearBackendStale(key)
		}
	}

	err := c.setLocal(key, value, ttl)
	if err == errCacheFull && !stored {
		c.recordLoss(ttl)
	}
	return err
}

// errCacheFull is returned when a RetainUnexpired cache has no room. Compared
// with ==: see errSetIfAbsentUnsupported.
var errCacheFull = errors.New("cache is full of unexpired entries")

func (c *UniversalCache) recordLoss(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	now := time.Now()
	atomic.StoreInt64(&c.lostAt, now.Unix())
	if until := now.Add(ttl).Unix(); until > atomic.LoadInt64(&c.lostUntil) {
		atomic.StoreInt64(&c.lostUntil, until)
	}
	c.logger.Errorf("UniversalCache[%s]: full at %d entries, a new entry was not kept; refusing logins made up to now", c.config.Type, c.config.MaxSize)
}

// LostBefore returns the unix time of the last refused entry while that entry
// would still be live, else 0. Anything issued up to then may be revoked.
func (c *UniversalCache) LostBefore() int64 {
	if until := atomic.LoadInt64(&c.lostUntil); until == 0 || time.Now().Unix() >= until {
		return 0
	}
	return atomic.LoadInt64(&c.lostAt)
}

// SetLocal stores in memory only, for values that a JSON round trip breaks
// (crypto keys, *big.Int, unexported fields that Yaegi exposes on Marshal). Each
// replica caches on its own.
func (c *UniversalCache) SetLocal(key string, value interface{}, ttl time.Duration) error {
	key = c.storeKey(key)
	if ttl == 0 {
		ttl = c.config.DefaultTTL
	}
	return c.setLocal(key, value, ttl)
}

// setLocal writes in memory; ttl is already resolved.
func (c *UniversalCache) setLocal(key string, value interface{}, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasRoomLocked(key) {
		return errCacheFull
	}
	c.setLocalLocked(key, value, ttl)
	return nil
}

// hasRoomLocked reports whether key may be written. Only a RetainUnexpired
// cache says no. Caller holds c.mu.
func (c *UniversalCache) hasRoomLocked(key string) bool {
	if !c.config.RetainUnexpired {
		return true
	}
	if _, held := c.items[key]; held || len(c.items) < c.config.MaxSize {
		return true
	}
	// A full scan per refused write would stall every reader.
	if now := time.Now(); now.Sub(c.lastPurge) >= time.Second {
		c.lastPurge = now
		for k, item := range c.items {
			if now.After(item.ExpiresAt) {
				c.removeItem(k, item)
			}
		}
	}
	return len(c.items) < c.config.MaxSize
}

// setLocalLocked writes in memory; the caller holds c.mu, so SetIfAbsent can
// check and insert atomically.
func (c *UniversalCache) setLocalLocked(key string, value interface{}, ttl time.Duration) {
	size := c.estimateSize(value)

	// Check the memory cap against the net growth, not the full new size.
	growth := size
	if existing, exists := c.items[key]; exists {
		growth = size - existing.Size
	}

	if !c.config.RetainUnexpired && c.rejectOversized(key, size) {
		return
	}

	if !c.config.RetainUnexpired && c.config.MaxMemoryBytes > 0 {
		for c.currentMemory+growth > c.config.MaxMemoryBytes && c.lruList.Len() > 0 {
			c.evictOldest()
		}
	}

	// Evict only for a new key, or the cache thrashes one below capacity.
	if _, present := c.items[key]; !present && !c.config.RetainUnexpired && c.lruList.Len() >= c.config.MaxSize {
		c.evictOldest()
	}

	now := time.Now()
	if existing, exists := c.items[key]; exists {
		c.currentMemory -= existing.Size
		c.lruList.Remove(existing.element)

		existing.Value = value
		existing.Size = size
		existing.ExpiresAt = now.Add(ttl)
		existing.LastAccessed = now
		existing.AccessCount++

		existing.element = c.lruList.PushFront(key)
		c.currentMemory += size
	} else {
		item := &CacheItem{
			Key:          key,
			Value:        value,
			Size:         size,
			ExpiresAt:    now.Add(ttl),
			LastAccessed: now,
			AccessCount:  1,
			CacheType:    c.config.Type,
			Metadata:     make(map[string]interface{}),
		}

		item.element = c.lruList.PushFront(key)
		c.items[key] = item

		c.currentSize++
		c.currentMemory += size
	}

	if c.logger.IsDebug() {
		c.logger.Debugf("UniversalCache[%s]: Set key=%s, ttl=%v, size=%d bytes",
			c.config.Type, key, ttl, size)
	}
}

// backendSetNXer is the optional atomic claim (Redis SET NX PX), forwarded by the
// circuit breaker and health check wrappers. Asserted, not part of CacheBackend.
type backendSetNXer interface {
	SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)
}

// errSetIfAbsentUnsupported: the backend has no SetNX. Do not fall back to a
// local claim, which lets two replicas both win; callers such as
// checkAndMarkLogoutJTIProcessed fall back to Get and Set. Compare with ==: under
// Yaegi errors.As panics and %w loses interpreted types.
var errSetIfAbsentUnsupported = errors.New("cache backend does not support atomic SetIfAbsent")

// SetIfAbsent stores value only if key is absent and reports whether this call
// stored it. Without a backend it is atomic under c.mu; with one, the backend
// SetNX decides for all replicas.
func (c *UniversalCache) SetIfAbsent(key string, value interface{}, ttl time.Duration) (bool, error) {
	key = c.storeKey(key)
	if ttl == 0 {
		ttl = c.config.DefaultTTL
	}

	if c.backend != nil {
		nx, ok := c.backend.(backendSetNXer)
		if !ok {
			c.logger.Debugf("SetIfAbsent: backend for key %s does not support atomic SetNX; caller must use its own shared-backend fallback", key)
			return false, errSetIfAbsentUnsupported
		}
		return c.setIfAbsentBackend(nx, key, value, ttl)
	}

	return c.setIfAbsentLocal(key, value, ttl)
}

// setIfAbsentBackend claims in the backend, then mirrors locally (best effort).
func (c *UniversalCache) setIfAbsentBackend(nx backendSetNXer, key string, value interface{}, ttl time.Duration) (bool, error) {
	data, err := c.serialize(value)
	if err != nil {
		c.logger.Errorf("SetIfAbsent: failed to serialize value for key %s: %v", key, err)
		return false, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	claimed, err := nx.SetNX(ctx, c.prefixKey(key), data, ttl)
	cancel()
	if err != nil {
		c.logger.Infof("SetIfAbsent: backend SetNX error for key %s: %v", key, err)
		return false, err
	}
	if !claimed {
		return false, nil
	}
	if lerr := c.setLocal(key, value, ttl); lerr != nil {
		c.logger.Debugf("SetIfAbsent: local mirror failed for key %s: %v", key, lerr)
	}
	return true, nil
}

// setIfAbsentLocal checks and inserts under one c.mu.
func (c *UniversalCache) setIfAbsentLocal(key string, value interface{}, ttl time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, exists := c.items[key]; exists && !time.Now().After(existing.ExpiresAt) {
		return false, nil
	}

	if !c.hasRoomLocked(key) {
		return false, errCacheFull
	}
	c.setLocalLocked(key, value, ttl)
	return true, nil
}

// Get retrieves a value from the cache
func (c *UniversalCache) Get(key string) (interface{}, bool) {
	given := key
	key = c.storeKey(given)
	if c.backend != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		data, ttl, exists, err := c.backend.Get(ctx, c.prefixKey(key))
		if err != nil {
			c.logger.Debugf("Backend get error for key %s: %v", key, err)
		} else if exists {
			var value interface{}
			if err := c.deserialize(data, &value); err != nil {
				c.logger.Errorf("Failed to deserialize value for key %s: %v", key, err)
			} else if localValue, stale := c.backendStaleLocalValue(key); stale && !(c.config.MonotonicMarkers && backendValueIsNewer(value, localValue)) {
				// A Set skipped its Delete, so the backend may be older: serve the local value.
				// For MonotonicMarkers only, a comparable backend timestamp that is not older
				// wins, as another replica may have written it.
				atomic.AddInt64(&c.hits, 1)
				return localValue, true
			} else {
				atomic.AddInt64(&c.hits, 1)
				// Copy locally with the backend's remaining TTL, so the copy never outlives the
				// entry. NoExpiryTTL uses DefaultTTL; any other non-positive TTL means expiring:
				// do not cache it.
				switch {
				case ttl == backends.NoExpiryTTL:
					_ = c.updateLocalCache(key, value, c.config.DefaultTTL)
				case ttl > 0:
					_ = c.updateLocalCache(key, value, ttl)
				}
				return value, true
			}
		} else if c.config.Type == CacheTypeBlacklist {
			// One release of compatibility: revocations written under "token:" before the
			// "blacklist:" namespace must keep denying. Older replicas do not see new ones
			// during a rolling deploy.
			if blacklisted, ok := c.checkLegacyBlacklistMarker(ctx, given); ok {
				atomic.AddInt64(&c.hits, 1)
				_ = c.updateLocalCache(key, blacklisted, c.config.DefaultTTL)
				return blacklisted, true
			}
		}
	}

	return c.getLocal(key)
}

// GetLocal reads memory only; pair it with SetLocal.
func (c *UniversalCache) GetLocal(key string) (interface{}, bool) {
	return c.getLocal(c.storeKey(key))
}

// getLocal returns the in-memory entry, honoring expiry and grace.
func (c *UniversalCache) getLocal(key string) (interface{}, bool) {
	// TTL-evicted caches read under RLock: under Yaegi a Lock per verification
	// serializes all requests.
	switch c.config.Type {
	case CacheTypeToken, CacheTypeJWK, CacheTypeSession, CacheTypeIntrospection, CacheTypeBlacklist:
		c.mu.RLock()
		item, exists := c.items[key]
		if !exists {
			c.mu.RUnlock()
			atomic.AddInt64(&c.misses, 1)
			return nil, false
		}
		if !time.Now().After(item.ExpiresAt) {
			value := item.Value
			c.mu.RUnlock()
			atomic.AddInt64(&c.hits, 1)
			return value, true
		}
		c.mu.RUnlock()
		// Miss without the write lock: a pending writer blocks every reader, so expired
		// tokens would serialize all requests. Cleanup removes the entry.
		atomic.AddInt64(&c.misses, 1)
		return nil, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	item, exists := c.items[key]
	if !exists {
		atomic.AddInt64(&c.misses, 1)
		return nil, false
	}

	now := time.Now()
	if now.After(item.ExpiresAt) {
		// Metadata grace applies only once activated.
		if c.config.Type == CacheTypeMetadata && c.config.MetadataConfig != nil {
			if gracePeriod, ok := item.Metadata["grace_period_active"].(bool); ok && gracePeriod {
				if c.shouldExtendGracePeriod(item, now) {
					newExpiry := c.calculateNewExpiry(item, now)
					if _, set := item.Metadata[graceOriginKey]; !set {
						item.Metadata[graceOriginKey] = item.ExpiresAt
					}
					item.ExpiresAt = newExpiry
					c.logger.Infof("UniversalCache[%s]: Extended grace period for key=%s until %v",
						c.config.Type, key, newExpiry)
				} else {
					c.removeItem(key, item)
					atomic.AddInt64(&c.misses, 1)
					return nil, false
				}
			} else {
				c.removeItem(key, item)
				atomic.AddInt64(&c.misses, 1)
				return nil, false
			}
		} else {
			c.removeItem(key, item)
			atomic.AddInt64(&c.misses, 1)
			return nil, false
		}
	}

	item.LastAccessed = now
	item.AccessCount++

	c.lruList.MoveToFront(item.element)

	atomic.AddInt64(&c.hits, 1)
	return item.Value, true
}

// Delete removes a key from the cache
func (c *UniversalCache) Delete(key string) bool {
	key = c.storeKey(key)
	if c.backend != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		if _, err := c.backend.Delete(ctx, c.prefixKey(key)); err != nil {
			c.logger.Debugf("Backend delete error for key %s: %v", key, err)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	item, exists := c.items[key]
	if !exists {
		return false
	}

	c.removeItem(key, item)
	return true
}

// Clear removes all items from the cache
func (c *UniversalCache) Clear() {
	if c.backend != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()

		if err := c.backend.Clear(ctx); err != nil {
			c.logger.Infof("Backend clear error: %v", err)
		}
	}

	c.clearLocal()
	c.logger.Debugf("UniversalCache[%s]: Cleared all items", c.config.Type)
}

// clearLocal drops the in-process items only. The backend keeps its data.
func (c *UniversalCache) clearLocal() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.items = make(map[string]*CacheItem)
	c.staleBackend = make(map[string]time.Time)
	c.lruList.Init()
	c.currentSize = 0
	c.currentMemory = 0
}

// Size returns the number of items in the cache
func (c *UniversalCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return int(c.currentSize)
}

// MemoryUsage returns the current memory usage in bytes
func (c *UniversalCache) MemoryUsage() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentMemory
}

// GetMetrics returns cache metrics
func (c *UniversalCache) GetMetrics() map[string]interface{} {
	c.mu.RLock()
	defer c.mu.RUnlock()

	hitRate := float64(0)
	total := atomic.LoadInt64(&c.hits) + atomic.LoadInt64(&c.misses)
	if total > 0 {
		hitRate = float64(atomic.LoadInt64(&c.hits)) / float64(total)
	}

	return map[string]interface{}{
		"type":       c.config.Type,
		"size":       c.currentSize,
		"entries":    c.currentSize, // Alias for backward compatibility
		"memory":     c.currentMemory,
		"hits":       atomic.LoadInt64(&c.hits),
		"misses":     atomic.LoadInt64(&c.misses),
		"evictions":  atomic.LoadInt64(&c.evictions),
		"hit_rate":   hitRate,
		"max_size":   c.config.MaxSize,
		"max_memory": c.config.MaxMemoryBytes,
	}
}

// Cleanup removes expired items.
func (c *UniversalCache) Cleanup() {
	c.cleanup()
}

// Close shuts down the cache
func (c *UniversalCache) Close() error {
	c.cancel()

	if c.cleanupTicker != nil {
		c.cleanupTicker.Stop()
	}

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		c.logger.Debug("UniversalCache[%s]: Timeout waiting for cleanup routine", c.config.Type)
	}

	// Never clear a shared backend: other managers and replicas use it.
	c.clearLocal()

	if c.backend != nil && c.ownsBackend {
		if err := c.backend.Close(); err != nil {
			c.logger.Infof("Failed to close cache backend: %v", err)
		}
	}

	c.logger.Debugf("UniversalCache[%s]: Closed", c.config.Type)
	return nil
}

// removeItem removes an item from the cache (must be called with lock held)
func (c *UniversalCache) removeItem(key string, item *CacheItem) {
	delete(c.items, key)
	delete(c.staleBackend, key)
	c.lruList.Remove(item.element)
	c.currentSize--
	c.currentMemory -= item.Size
}

// evictOldest evicts the oldest item from the cache (must be called with lock held)
func (c *UniversalCache) evictOldest() {
	elem := c.lruList.Back()
	if elem == nil {
		return
	}
	key, _ := elem.Value.(string) // Safe to ignore: cache internal type assertion
	if item, exists := c.items[key]; exists && item.element == elem {
		c.removeItem(key, item)
		atomic.AddInt64(&c.evictions, 1)
		if c.logger.IsDebug() {
			c.logger.Debugf("UniversalCache[%s]: Evicted key=%s", c.config.Type, key)
		}
		return
	}
	// Dangling node: drop it directly so an eviction loop always terminates.
	c.lruList.Remove(elem)
	if c.currentSize > 0 {
		c.currentSize--
	}
}

// rejectOversized drops a value larger than the whole memory cap instead of
// flushing every other entry to fit it. A stale copy under the key is removed.
// Caller holds c.mu.
func (c *UniversalCache) rejectOversized(key string, size int64) bool {
	if c.config.MaxMemoryBytes <= 0 || size <= c.config.MaxMemoryBytes {
		return false
	}
	if existing, ok := c.items[key]; ok {
		c.removeItem(key, existing)
	}
	c.logger.Infof("UniversalCache[%s]: dropped oversized value key=%s size=%d cap=%d",
		c.config.Type, key, size, c.config.MaxMemoryBytes)
	return true
}

// SetMaxSize sets the maximum size and evicts items if necessary
func (c *UniversalCache) SetMaxSize(newSize int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if newSize < 1 {
		newSize = 1 // a non-positive bound would spin the eviction loop forever
	}
	oldSize := c.config.MaxSize
	c.config.MaxSize = newSize

	if newSize < oldSize && !c.config.RetainUnexpired {
		for c.lruList.Len() > newSize {
			c.evictOldest()
		}
		c.logger.Infof("UniversalCache[%s]: Resized from %d to %d, evicted %d items",
			c.config.Type, oldSize, newSize, oldSize-c.lruList.Len())
	}
}

// ActivateGracePeriod activates grace period for a specific key (e.g., due to provider outage)
func (c *UniversalCache) ActivateGracePeriod(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if item, exists := c.items[key]; exists {
		item.Metadata["grace_period_active"] = true
		c.logger.Infof("UniversalCache[%s]: Activated grace period for key=%s", c.config.Type, key)
	}
}

// startCleanup starts the background cleanup routine
func (c *UniversalCache) startCleanup() {
	c.cleanupTicker = time.NewTicker(c.config.CleanupInterval)
	c.wg.Add(1)

	go func() {
		defer c.wg.Done()

		for {
			select {
			case <-c.ctx.Done():
				return
			case <-c.cleanupTicker.C:
				c.cleanup()
			}
		}
	}()
}

// cleanup removes expired items from the cache
func (c *UniversalCache) cleanup() {
	now := time.Now()
	c.pruneLegacyBlacklistMisses(now)

	c.mu.Lock()
	defer c.mu.Unlock()

	var toRemove []string

	for key, item := range c.items {
		if now.After(item.ExpiresAt) {
			if c.config.Type == CacheTypeMetadata && c.config.MetadataConfig != nil {
				if gracePeriod, ok := item.Metadata["grace_period_active"].(bool); ok && gracePeriod {
					if !c.shouldExtendGracePeriod(item, now) {
						toRemove = append(toRemove, key)
					}
				} else {
					toRemove = append(toRemove, key)
				}
			} else {
				toRemove = append(toRemove, key)
			}
		}
	}

	for _, key := range toRemove {
		if item, exists := c.items[key]; exists {
			c.removeItem(key, item)
		}
	}

	if len(toRemove) > 0 {
		c.logger.Debugf("UniversalCache[%s]: Cleaned up %d expired items",
			c.config.Type, len(toRemove))
	}
}

// estimateSize roughly estimates the size of value.
func (c *UniversalCache) estimateSize(value interface{}) int64 {
	switch v := value.(type) {
	case string:
		return int64(len(v))
	case []byte:
		return int64(len(v))
	case map[string]interface{}:
		return int64(len(v) * 100)
	default:
		return 64
	}
}

// graceOriginKey holds the item's first expiry once grace has started.
const graceOriginKey = "grace_origin"

// shouldExtendGracePeriod determines if grace period should be extended
func (c *UniversalCache) shouldExtendGracePeriod(item *CacheItem, now time.Time) bool {
	if c.config.MetadataConfig == nil {
		return false
	}

	maxGrace := c.config.MetadataConfig.MaxGracePeriod

	if fieldName, ok := item.Metadata["field"].(string); ok {
		for _, critical := range c.config.MetadataConfig.SecurityCriticalFields {
			if fieldName == critical {
				maxGrace = c.config.MetadataConfig.SecurityCriticalMaxGracePeriod
				break
			}
		}
	}

	origin := item.ExpiresAt
	if o, ok := item.Metadata[graceOriginKey].(time.Time); ok {
		origin = o
	}
	timeSinceExpiry := now.Sub(origin)
	return timeSinceExpiry <= maxGrace
}

// calculateNewExpiry calculates the new expiry time with progressive grace periods
func (c *UniversalCache) calculateNewExpiry(item *CacheItem, now time.Time) time.Time {
	if c.config.MetadataConfig == nil {
		return now.Add(c.config.DefaultTTL)
	}

	var gracePeriod time.Duration
	switch {
	case item.AccessCount < 5:
		gracePeriod = c.config.MetadataConfig.GracePeriod
	case item.AccessCount < 10:
		gracePeriod = c.config.MetadataConfig.ExtendedGracePeriod
	default:
		gracePeriod = c.config.MetadataConfig.MaxGracePeriod
	}

	if fieldName, ok := item.Metadata["field"].(string); ok {
		for _, critical := range c.config.MetadataConfig.SecurityCriticalFields {
			if fieldName == critical && gracePeriod > c.config.MetadataConfig.SecurityCriticalMaxGracePeriod {
				gracePeriod = c.config.MetadataConfig.SecurityCriticalMaxGracePeriod
				break
			}
		}
	}

	return now.Add(gracePeriod)
}

// SetWithMetadata sets a value with additional metadata
func (c *UniversalCache) SetWithMetadata(key string, value interface{}, ttl time.Duration, metadata map[string]interface{}) error {
	err := c.Set(key, value, ttl)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if item, exists := c.items[c.storeKey(key)]; exists {
		for k, v := range metadata {
			item.Metadata[k] = v
		}
	}

	return nil
}

// BlacklistToken marks token revoked for ttl.
func (c *UniversalCache) BlacklistToken(token string, ttl time.Duration) error {
	if c.config.Type != CacheTypeToken {
		return fmt.Errorf("blacklist operation only available for token cache")
	}

	if ttl <= 0 && c.config.TokenConfig != nil {
		ttl = c.config.TokenConfig.BlacklistTTL
	}

	return c.SetWithMetadata(token, true, ttl, map[string]interface{}{
		"blacklisted":    true,
		"blacklisted_at": time.Now(),
	})
}

// IsTokenBlacklisted checks if a token is blacklisted
func (c *UniversalCache) IsTokenBlacklisted(token string) bool {
	if c.config.Type != CacheTypeToken {
		return false
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	if item, exists := c.items[token]; exists {
		if blacklisted, ok := item.Metadata["blacklisted"].(bool); ok {
			return blacklisted
		}
	}

	return false
}

// Mutex returns the cache mutex for backward compatibility
func (c *UniversalCache) Mutex() *sync.RWMutex {
	return &c.mu
}

// Strategy returns the cache strategy for backward compatibility
func (c *UniversalCache) Strategy() CacheStrategy {
	return c.config.Strategy
}

// serialize converts a value to bytes for backend storage
func (c *UniversalCache) serialize(value interface{}) ([]byte, error) {
	// []byte is stored raw with a marker, not JSON-encoded to base64.
	if bytes, ok := value.([]byte); ok {
		if len(bytes) > maxCacheEntrySize {
			return nil, fmt.Errorf("cache entry size %d exceeds maximum allowed size %d", len(bytes), maxCacheEntrySize)
		}
		if len(bytes) == maxCacheEntrySize {
			return nil, fmt.Errorf("cache entry size would overflow when adding marker byte")
		}

		// Marker 0x00: raw bytes.
		result := make([]byte, len(bytes)+1)
		result[0] = 0x00
		copy(result[1:], bytes)
		return result, nil
	}

	// Marker 0x01: JSON.
	jsonData, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}

	if len(jsonData) > maxCacheEntrySize {
		return nil, fmt.Errorf("serialized cache entry size %d exceeds maximum allowed size %d", len(jsonData), maxCacheEntrySize)
	}
	if len(jsonData) == maxCacheEntrySize {
		return nil, fmt.Errorf("serialized cache entry size would overflow when adding marker byte")
	}

	result := make([]byte, len(jsonData)+1)
	result[0] = 0x01
	copy(result[1:], jsonData)
	return result, nil
}

// deserialize converts bytes from backend storage to a value
func (c *UniversalCache) deserialize(data []byte, value interface{}) error {
	if len(data) == 0 {
		return fmt.Errorf("cannot deserialize empty data")
	}

	if data[0] == 0x00 {
		rawBytes := data[1:]
		if ptr, ok := value.(*interface{}); ok {
			*ptr = rawBytes
			return nil
		}
		return fmt.Errorf("cannot deserialize raw bytes into %T", value)
	}

	if data[0] == 0x01 {
		return json.Unmarshal(data[1:], value)
	}

	// Unmarked legacy data: try JSON, else raw bytes.
	if err := json.Unmarshal(data, value); err != nil {
		if ptr, ok := value.(*interface{}); ok {
			*ptr = data
			return nil
		}
		return err
	}
	return nil
}

// prefixKey adds a cache type prefix to the key for backend storage
func (c *UniversalCache) prefixKey(key string) string {
	return fmt.Sprintf("%s:%s", c.config.Type, key)
}

// legacyBlacklistPrefix is the former namespace of blacklist entries.
const legacyBlacklistPrefix = "token:"

// legacyBlacklistMissCacheTTL: how long a legacy miss is remembered, to spare a
// Redis round trip on the verification path.
const legacyBlacklistMissCacheTTL = 30 * time.Second

// legacyBlacklistTrueMarker is serialize(true). Comparing bytes avoids decoding
// cached claims maps under the same key.
var legacyBlacklistTrueMarker = []byte{0x01, 't', 'r', 'u', 'e'}

// The unmarked form written up to v0.8.17; keep honoring it after upgrades.
var legacyBlacklistTrueMarkerNoTypeByte = legacyBlacklistTrueMarker[1:]

// checkLegacyBlacklistMarker reads markers that older releases store under the
// raw key, in "blacklist:" and "token:". Only boolean true counts, as "token:"
// also holds claims. Misses are cached, so a marker from an older replica can take
// legacyBlacklistMissCacheTTL to apply.
func (c *UniversalCache) checkLegacyBlacklistMarker(ctx context.Context, key string) (bool, bool) {
	if c.legacyBlacklistRecentlyMissed(key) {
		return false, false
	}

	for _, name := range []string{c.prefixKey(key), legacyBlacklistPrefix + key} {
		data, _, exists, err := c.backend.Get(ctx, name)
		if err == nil && exists && (bytesEqual(data, legacyBlacklistTrueMarker) || bytesEqual(data, legacyBlacklistTrueMarkerNoTypeByte)) {
			return true, true
		}
	}

	c.recordLegacyBlacklistMiss(key)
	return false, false
}

// bytesEqual avoids importing bytes.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// legacyBlacklistMissDigest keeps map entries small; the key is a caller-supplied
// token.
func legacyBlacklistMissDigest(key string) [sha256.Size]byte {
	return sha256.Sum256([]byte(key))
}

// legacyBlacklistRecentlyMissed reports whether key's legacy-namespace
// lookup is still inside its remembered miss window.
func (c *UniversalCache) legacyBlacklistRecentlyMissed(key string) bool {
	c.legacyBlacklistMissMu.Lock()
	defer c.legacyBlacklistMissMu.Unlock()
	until, ok := c.legacyBlacklistMissUntil[legacyBlacklistMissDigest(key)]
	return ok && time.Now().Before(until)
}

// recordLegacyBlacklistMiss remembers a miss. The map is capped at MaxSize
// (callers control the keys before verification): prune, else do not record.
func (c *UniversalCache) recordLegacyBlacklistMiss(key string) {
	digest := legacyBlacklistMissDigest(key)
	now := time.Now()

	c.legacyBlacklistMissMu.Lock()
	defer c.legacyBlacklistMissMu.Unlock()

	if _, exists := c.legacyBlacklistMissUntil[digest]; !exists && len(c.legacyBlacklistMissUntil) >= c.config.MaxSize {
		for k, until := range c.legacyBlacklistMissUntil {
			if !now.Before(until) {
				delete(c.legacyBlacklistMissUntil, k)
			}
		}
	}

	if _, exists := c.legacyBlacklistMissUntil[digest]; !exists && len(c.legacyBlacklistMissUntil) >= c.config.MaxSize {
		return
	}

	c.legacyBlacklistMissUntil[digest] = now.Add(legacyBlacklistMissCacheTTL)
}

// pruneLegacyBlacklistMisses drops expired entries from cleanup.
func (c *UniversalCache) pruneLegacyBlacklistMisses(now time.Time) {
	c.legacyBlacklistMissMu.Lock()
	defer c.legacyBlacklistMissMu.Unlock()
	for digest, until := range c.legacyBlacklistMissUntil {
		if !now.Before(until) {
			delete(c.legacyBlacklistMissUntil, digest)
		}
	}
}

// isTimeoutOrDeadlineError: the outcome is unknown, the write may still land.
func isTimeoutOrDeadlineError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return false
}

// backendStaleMarkTTL bounds a stale mark, so a newer write of another replica is
// not ignored forever. A var for tests.
var backendStaleMarkTTL = 5 * time.Second

// markBackendStale marks key after Set skipped its Delete.
func (c *UniversalCache) markBackendStale(key string) {
	c.mu.Lock()
	c.staleBackend[key] = time.Now()
	c.mu.Unlock()
}

// clearBackendStale runs after a successful backend Set.
func (c *UniversalCache) clearBackendStale(key string) {
	c.mu.Lock()
	delete(c.staleBackend, key)
	c.mu.Unlock()
}

// backendStaleLocalValue returns the live local value while key is marked, and
// drops an expired mark.
func (c *UniversalCache) backendStaleLocalValue(key string) (interface{}, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	markedAt, stale := c.staleBackend[key]
	if !stale {
		return nil, false
	}
	// A MonotonicMarkers mark lasts as long as the entry: aging it out would return to
	// an older backend marker and drop a logout whose Redis write failed.
	if !c.config.MonotonicMarkers && time.Since(markedAt) > backendStaleMarkTTL {
		delete(c.staleBackend, key)
		return nil, false
	}
	item, exists := c.items[key]
	if !exists || time.Now().After(item.ExpiresAt) {
		return nil, false
	}
	return item.Value, true
}

// backendValueIsNewer reports a backend timestamp not older than the local one;
// false for non-numbers. Only for MonotonicMarkers: elsewhere larger is not newer.
func backendValueIsNewer(backendValue, localValue interface{}) bool {
	backendNum, backendOK := comparableTimestamp(backendValue)
	localNum, localOK := comparableTimestamp(localValue)
	if !backendOK || !localOK {
		return false
	}
	return backendNum >= localNum
}

// comparableTimestamp converts int64, float64 or json.Number to int64.
func comparableTimestamp(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	}
	return 0, false
}

// updateLocalCache updates the local cache with a value from the backend
func (c *UniversalCache) updateLocalCache(key string, value interface{}, ttl time.Duration) error {
	size := c.estimateSize(value)

	c.mu.Lock()
	defer c.mu.Unlock()

	// A full RetainUnexpired cache skips the copy.
	if !c.hasRoomLocked(key) {
		return nil
	}

	// Net growth, as in setLocal.
	growth := size
	if existing, exists := c.items[key]; exists {
		growth = size - existing.Size
	}

	if !c.config.RetainUnexpired && c.rejectOversized(key, size) {
		return nil
	}

	if !c.config.RetainUnexpired && c.config.MaxMemoryBytes > 0 {
		for c.currentMemory+growth > c.config.MaxMemoryBytes && c.lruList.Len() > 0 {
			c.evictOldest()
		}
	}

	// Evict only for a new key.
	if _, present := c.items[key]; !present && !c.config.RetainUnexpired && c.lruList.Len() >= c.config.MaxSize {
		c.evictOldest()
	}

	now := time.Now()
	// Replace in place: a second list node for the key would orphan the first and
	// make evictOldest spin under c.mu.
	if existing, exists := c.items[key]; exists {
		c.currentMemory -= existing.Size
		c.lruList.Remove(existing.element)

		existing.Value = value
		existing.Size = size
		existing.ExpiresAt = now.Add(ttl)
		existing.LastAccessed = now
		existing.AccessCount++

		existing.element = c.lruList.PushFront(key)
		c.currentMemory += size

		return nil
	}

	item := &CacheItem{
		Key:          key,
		Value:        value,
		Size:         size,
		ExpiresAt:    now.Add(ttl),
		LastAccessed: now,
		AccessCount:  1,
		CacheType:    c.config.Type,
		Metadata:     make(map[string]interface{}),
	}

	item.element = c.lruList.PushFront(key)
	c.items[key] = item

	c.currentSize++
	c.currentMemory += size

	return nil
}
