package traefikoidc

import (
	"reflect"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fields that do not select a backend and so stay out of the fingerprint.
var fingerprintExemptFields = map[string]string{
	"Enabled": "gates fingerprinting itself: a disabled config maps to the shared memory backend",
}

// perturbRedisConfigField returns a copy of base with field i changed.
func perturbRedisConfigField(t *testing.T, base RedisConfig, i int) RedisConfig {
	t.Helper()
	cp := base
	f := reflect.ValueOf(&cp).Elem().Field(i)
	switch f.Kind() {
	case reflect.String:
		f.SetString(f.String() + "-changed")
	case reflect.Int, reflect.Int64:
		f.SetInt(f.Int() + 7)
	case reflect.Bool:
		f.SetBool(!f.Bool())
	default:
		t.Fatalf("RedisConfig field %s has kind %s: teach this test how to perturb it", reflect.TypeOf(base).Field(i).Name, f.Kind())
	}
	return cp
}

// A new RedisConfig field fails this test until it is hashed or exempted.
func TestRedisConfigFingerprint_CoversEveryField(t *testing.T) {
	base := RedisConfig{Enabled: true, Address: "redis:6379", KeyPrefix: "p:", Password: "pw", CacheMode: "redis"}
	baseFP := redisConfigFingerprint(&base)
	require.NotEmpty(t, baseFP)

	typ := reflect.TypeOf(base)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if _, exempt := fingerprintExemptFields[name]; exempt {
			continue
		}
		changed := perturbRedisConfigField(t, base, i)
		assert.NotEqual(t, baseFP, redisConfigFingerprint(&changed), "changing %s must change the fingerprint", name)
	}
}

func TestGetGlobalCacheManagerWithConfig_ConcurrentSameConfigSharesOne(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)

	const n = 32
	got := make([]*CacheManager, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i] = GetGlobalCacheManagerWithConfig(nil, &Config{})
		}(i)
	}
	wg.Wait()

	for i := 1; i < n; i++ {
		assert.Same(t, got[0], got[i])
	}
}

func TestGetGlobalCacheManager_ConcurrentWithCleanup(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				cm := GetGlobalCacheManagerWithConfig(nil, &Config{})
				assert.NotNil(t, cm)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = CleanupGlobalCacheManager()
			}
		}()
	}
	wg.Wait()
}
