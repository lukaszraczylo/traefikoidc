package traefikoidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newIsolationRedisConfig(addr string) *Config {
	return &Config{
		LogLevel: "error",
		Redis: &RedisConfig{
			Enabled:   true,
			Address:   addr,
			CacheMode: "redis",
			KeyPrefix: "iso:",
		},
	}
}

func startIsolationRedis(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)
	return mr
}

func closeManagerOnCleanup(t *testing.T, cms ...*CacheManager) {
	t.Helper()
	t.Cleanup(func() {
		for _, cm := range cms {
			_ = cm.Close()
		}
	})
}

// A second middleware instance with a different Redis config must get its own
// backend instead of silently reusing the first instance's.
func TestCacheManagerRegistry_DistinctRedisConfigsGetDistinctManagers(t *testing.T) {
	mrA := startIsolationRedis(t)
	mrB := startIsolationRedis(t)

	cmA := GetGlobalCacheManagerWithConfig(nil, newIsolationRedisConfig(mrA.Addr()))
	cmB := GetGlobalCacheManagerWithConfig(nil, newIsolationRedisConfig(mrB.Addr()))
	closeManagerOnCleanup(t, cmA, cmB)

	require.NotSame(t, cmA, cmB, "different Redis servers must not share a cache manager")
	require.NotSame(t, cmA.manager, cmB.manager)

	require.NoError(t, cmB.manager.GetBlacklistCache().Set("revoked-token", true, time.Hour))

	assert.Eventually(t, func() bool { return len(mrB.Keys()) > 0 }, 2*time.Second, 10*time.Millisecond,
		"write through instance B must land in B's Redis")
	assert.Empty(t, mrA.Keys(), "write through instance B must not reach A's Redis")
}

func TestCacheManagerRegistry_FingerprintSelectsManager(t *testing.T) {
	mr := startIsolationRedis(t)
	base := func() *Config { return newIsolationRedisConfig(mr.Addr()) }

	tests := []struct {
		name   string
		mutate func(c *Config)
		same   bool
	}{
		{"identical config", func(c *Config) {}, true},
		{"different DB", func(c *Config) { c.Redis.DB = 3 }, false},
		{"different key prefix", func(c *Config) { c.Redis.KeyPrefix = "other:" }, false},
		{"different password", func(c *Config) { c.Redis.Password = "secret" }, false},
		{"TLS toggled", func(c *Config) { c.Redis.EnableTLS = true }, false},
		{"TLS verify toggled", func(c *Config) { c.Redis.TLSSkipVerify = true }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ref := GetGlobalCacheManagerWithConfig(nil, base())
			cfg := base()
			tc.mutate(cfg)
			got := GetGlobalCacheManagerWithConfig(nil, cfg)
			closeManagerOnCleanup(t, ref, got)
			if tc.same {
				assert.Same(t, ref, got)
			} else {
				assert.NotSame(t, ref, got)
			}
		})
	}
}

func TestCacheManagerRegistry_NoRedisSharesDefaultEntry(t *testing.T) {
	disabled := &Config{Redis: &RedisConfig{Enabled: false, Address: "ignored:6379"}}
	a := GetGlobalCacheManagerWithConfig(nil, nil)
	b := GetGlobalCacheManagerWithConfig(nil, &Config{})
	c := GetGlobalCacheManagerWithConfig(nil, disabled)
	assert.Same(t, a, b)
	assert.Same(t, a, c)
	assert.Same(t, a, GetGlobalCacheManager(nil))
}

func TestRedisFingerprint_NeverExposesPassword(t *testing.T) {
	fp := redisFingerprint(&Config{Redis: &RedisConfig{Enabled: true, Address: "a:6379", Password: "hunter2-secret"}})
	require.NotEmpty(t, fp)
	assert.NotContains(t, fp, "hunter2-secret")
}

// The DCR credentials store must follow the instance's own Redis config.
func TestDCRStore_UsesInstanceCacheManager(t *testing.T) {
	mrA := startIsolationRedis(t)
	mrB := startIsolationRedis(t)
	cmA := GetGlobalCacheManagerWithConfig(nil, newIsolationRedisConfig(mrA.Addr()))
	cmB := GetGlobalCacheManagerWithConfig(nil, newIsolationRedisConfig(mrB.Addr()))
	closeManagerOnCleanup(t, cmA, cmB)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ClientRegistrationResponse{ClientID: "reg-client", ClientSecret: "reg-secret"})
	}))
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inst := &TraefikOidc{
		logger:          GetSingletonNoOpLogger(),
		dcrSessionKey:   strings.Repeat("k", 32),
		httpClient:      ts.Client(),
		ctx:             ctx,
		providerURL:     ts.URL,
		registrationURL: ts.URL,
		cacheManager:    cmB,
		dcrConfig: &DynamicClientRegistrationConfig{
			Enabled:            true,
			PersistCredentials: true,
			StorageBackend:     string(DCRStorageBackendRedis),
			ClientMetadata: &ClientRegistrationMetadata{
				RedirectURIs: []string{"https://example.com/callback"},
			},
		},
	}
	inst.performDynamicClientRegistration()

	require.Equal(t, "reg-client", inst.clientID)
	assert.Eventually(t, func() bool { return len(mrB.Keys()) > 0 }, 2*time.Second, 10*time.Millisecond,
		"DCR credentials must be persisted to the instance's Redis")
	assert.Empty(t, mrA.Keys(), "DCR credentials must not reach another instance's Redis")
}

func newNamespacedInstance(ns string, blacklist, tokenType, refresh CacheInterface) *TraefikOidc {
	tc := &TokenCache{cache: NewUniversalCache(UniversalCacheConfig{Type: CacheTypeToken, MaxSize: 10, Logger: GetSingletonNoOpLogger(), SkipAutoCleanup: true})}
	tc.SetNamespace(ns)
	return &TraefikOidc{
		logger:             GetSingletonNoOpLogger(),
		tokenCache:         tc,
		tokenBlacklist:     blacklist,
		tokenTypeCache:     tokenType,
		refreshResultCache: refresh,
		clientID:           "client",
	}
}

func TestSharedCaches_TokenTypeVerdictIsInstanceScoped(t *testing.T) {
	shared := NewCache()
	t.Cleanup(shared.Close)
	x := newNamespacedInstance("issuer-x|client|", nil, shared, nil)
	y := newNamespacedInstance("issuer-y|client|", nil, shared, nil)

	token := "same.opaque.token"
	asID := &JWT{Claims: map[string]interface{}{"nonce": "n"}}
	asAccess := &JWT{Claims: map[string]interface{}{"scope": "read"}}

	require.True(t, x.detectTokenType(asID, token))
	assert.False(t, y.detectTokenType(asAccess, token),
		"instance Y must not inherit instance X's cached token-type verdict")
}

func TestSharedCaches_RefreshResultIsInstanceScoped(t *testing.T) {
	shared := NewCache()
	t.Cleanup(shared.Close)
	x := newNamespacedInstance("issuer-x|client|", nil, nil, shared)
	y := newNamespacedInstance("issuer-y|client|", nil, nil, shared)
	xAgain := newNamespacedInstance("issuer-x|client|", nil, nil, shared)

	x.cacheRefreshResult("session-1", &TokenResponse{AccessToken: "x-access"})

	_, seenByY := y.lookupCachedRefreshResult("session-1")
	assert.False(t, seenByY, "refresh result cached by X must not be served to Y")

	got, seenByX := xAgain.lookupCachedRefreshResult("session-1")
	require.True(t, seenByX, "same-namespace instances still dedupe")
	assert.Equal(t, "x-access", got.AccessToken)
}

func TestSharedCaches_BlacklistNamespaceAndLegacyCompat(t *testing.T) {
	const token = "aaaa.bbbb.cccc"
	tests := []struct {
		name        string
		seed        func(shared CacheInterface, x *TraefikOidc)
		wantX       bool
		wantY       bool
		wantLegacyK bool
	}{
		{
			name:  "raw-token revocation by X is written bare and honored everywhere",
			seed:  func(_ CacheInterface, x *TraefikOidc) { x.RevokeToken(token) },
			wantX: true, wantY: true, wantLegacyK: true,
		},
		{
			name:  "legacy un-namespaced entry still honored by every namespace",
			seed:  func(shared CacheInterface, _ *TraefikOidc) { shared.Set(token, true, time.Hour) },
			wantX: true, wantY: true, wantLegacyK: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			shared := NewCache()
			t.Cleanup(shared.Close)
			x := newNamespacedInstance("issuer-x|client|", shared, nil, nil)
			y := newNamespacedInstance("issuer-y|client|", shared, nil, nil)

			tc.seed(shared, x)

			assert.Equal(t, tc.wantX, x.isTokenBlacklisted(token), "instance X")
			assert.Equal(t, tc.wantY, y.isTokenBlacklisted(token), "instance Y")
			_, legacy := shared.Get(token)
			assert.Equal(t, tc.wantLegacyK, legacy, "legacy un-namespaced key presence")

			xErr := x.verifyTokenWithOpts(token)
			require.Error(t, xErr)
			assert.Equal(t, tc.wantX, strings.Contains(xErr.Error(), "blacklisted"), "verify on X: %v", xErr)
			yErr := y.verifyTokenWithOpts(token)
			require.Error(t, yErr)
			assert.Equal(t, tc.wantY, strings.Contains(yErr.Error(), "blacklisted"), "verify on Y: %v", yErr)
		})
	}
}

func TestSharedCaches_BlacklistEmptyNamespaceUsesLegacyKey(t *testing.T) {
	shared := NewCache()
	t.Cleanup(shared.Close)
	inst := newNamespacedInstance("", shared, nil, nil)
	shared.Set("jti-1", true, time.Hour)
	assert.True(t, inst.isJTIBlacklisted("jti-1"))
	assert.Equal(t, "jti-1", inst.instanceCacheKey("jti-1"))
}

func TestRedisBackendClear_RefusesEmptyPrefix(t *testing.T) {
	mr := startIsolationRedis(t)
	mr.Set("other-app:key", "keep-me")
	mr.Set("another", "keep-me-too")

	cfg := backends.DefaultRedisConfig(mr.Addr())
	cfg.RedisPrefix = ""
	be, err := backends.NewRedisBackend(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = be.Close() })

	err = be.Clear(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, backends.ErrClearWithoutPrefix)
	assert.True(t, mr.Exists("other-app:key"), "foreign key must survive")
	assert.True(t, mr.Exists("another"), "foreign key must survive")
}

func TestRedisBackendClear_WithPrefixOnlyRemovesOwnKeys(t *testing.T) {
	mr := startIsolationRedis(t)
	mr.Set("other-app:key", "keep-me")

	cfg := backends.DefaultRedisConfig(mr.Addr())
	cfg.RedisPrefix = "mine:"
	be, err := backends.NewRedisBackend(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = be.Close() })

	ctx := context.Background()
	require.NoError(t, be.Set(ctx, "k", []byte("v"), time.Minute))
	require.True(t, mr.Exists("mine:k"))

	require.NoError(t, be.Clear(ctx))
	assert.False(t, mr.Exists("mine:k"))
	assert.True(t, mr.Exists("other-app:key"))
}

func blacklistTestJWT(t *testing.T, jti string) string {
	t.Helper()
	enc := func(v interface{}) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	exp := time.Now().Add(time.Hour).Unix()
	return enc(map[string]string{"alg": "none"}) + "." + enc(map[string]interface{}{"jti": jti, "exp": exp}) + ".sig"
}

// The signed-content key carries no namespace, so every instance reads it.
func TestRevokeToken_ReadableByUnnamespacedReader(t *testing.T) {
	shared := NewCache()
	t.Cleanup(shared.Close)
	x := newNamespacedInstance("issuer-x|client|", shared, nil, nil)
	legacy := newNamespacedInstance("", shared, nil, nil)

	token := blacklistTestJWT(t, "jti-raw")
	x.RevokeToken(token)

	assert.True(t, legacy.isTokenBlacklisted(token), "un-namespaced reader must honor the revocation")
	_, bare := shared.Get(signedContentKey(token))
	assert.True(t, bare, "the signed content must be stored without a namespace")
}

func TestRevokeToken_JTIIsScopedToNamespace(t *testing.T) {
	shared := NewCache()
	t.Cleanup(shared.Close)
	x := newNamespacedInstance("issuer-x|client|", shared, nil, nil)
	y := newNamespacedInstance("issuer-y|client|", shared, nil, nil)

	x.RevokeToken(blacklistTestJWT(t, "jti-shared"))

	assert.True(t, x.isJTIBlacklisted("jti-shared"))
	assert.False(t, y.isJTIBlacklisted("jti-shared"), "jti revoked by X must not be visible to Y")
}

func TestBlacklist_LegacyBareJTIStillHonored(t *testing.T) {
	shared := NewCache()
	t.Cleanup(shared.Close)
	x := newNamespacedInstance("issuer-x|client|", shared, nil, nil)
	shared.Set("jti-legacy", true, time.Hour)

	assert.True(t, x.isJTIBlacklisted("jti-legacy"))
}
