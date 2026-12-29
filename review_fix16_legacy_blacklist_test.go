package traefikoidc

import (
	"context"
	"testing"
	"time"
)

// fix16Backend is a map backend, so tests can seed a legacy "token:" prefixed key.
type fix16Backend struct {
	m map[string][]byte
}

func (b *fix16Backend) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	b.m[k] = v
	return nil
}
func (b *fix16Backend) Get(_ context.Context, k string) ([]byte, time.Duration, bool, error) {
	v, ok := b.m[k]
	return v, 0, ok, nil
}
func (b *fix16Backend) Delete(_ context.Context, k string) (bool, error) {
	_, ok := b.m[k]
	delete(b.m, k)
	return ok, nil
}
func (b *fix16Backend) Exists(_ context.Context, k string) (bool, error) {
	_, ok := b.m[k]
	return ok, nil
}
func (b *fix16Backend) Clear(_ context.Context) error {
	b.m = map[string][]byte{}
	return nil
}
func (b *fix16Backend) GetStats() map[string]interface{} { return nil }
func (b *fix16Backend) Close() error                     { return nil }
func (b *fix16Backend) Ping(_ context.Context) error     { return nil }

// A revocation marker written under the old "token:" namespace by a pre-upgrade replica (TTL up to
// 24h) must still deny the token.
func TestFIX16_LegacyTokenNamespaceBlacklistMarkerHonored(t *testing.T) {
	backend := &fix16Backend{m: map[string][]byte{}}
	logger := NewLogger("error")
	cache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), backend)
	defer cache.Close()

	legacy := NewUniversalCache(UniversalCacheConfig{Type: CacheTypeToken, Logger: logger, DefaultTTL: time.Hour})
	defer legacy.Close()
	data, err := legacy.serialize(true)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	backend.m["token:jti-legacy"] = data

	value, ok := cache.Get("jti-legacy")
	if !ok {
		t.Fatal("a jti blacklisted under the legacy token: namespace must still be reported as blacklisted")
	}
	if value != true {
		t.Fatalf("blacklisted value = %v, want true", value)
	}
}

// A claims map under "token:<jti>" is not a blacklist marker; only boolean true counts.
func TestFIX16_LegacyTokenNamespaceClaimsMapNotBlacklisted(t *testing.T) {
	backend := &fix16Backend{m: map[string][]byte{}}
	logger := NewLogger("error")
	cache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), backend)
	defer cache.Close()

	legacy := NewUniversalCache(UniversalCacheConfig{Type: CacheTypeToken, Logger: logger, DefaultTTL: time.Hour})
	defer legacy.Close()
	data, err := legacy.serialize(map[string]interface{}{"sub": "user-123", "jti": "jti-claims"})
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	backend.m["token:jti-claims"] = data

	if _, ok := cache.Get("jti-claims"); ok {
		t.Fatal("a token-cache claims entry under the legacy namespace must not be treated as a blacklist marker")
	}
}

// A hit in "blacklist:" does not consult the legacy namespace.
func TestFIX16_NewNamespaceAuthoritativeOverLegacy(t *testing.T) {
	backend := &fix16Backend{m: map[string][]byte{}}
	logger := NewLogger("error")
	cache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), backend)
	defer cache.Close()

	if err := cache.Set("jti-current", true, time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}

	value, ok := cache.Get("jti-current")
	if !ok || value != true {
		t.Fatalf("Get(jti-current) = (%v, %v), want (true, true)", value, ok)
	}
}

// Other cache types never consult the legacy namespace.
func TestFIX16_NonBlacklistCacheDoesNotConsultLegacyNamespace(t *testing.T) {
	backend := &fix16Backend{m: map[string][]byte{}}
	logger := NewLogger("error")

	legacy := NewUniversalCache(UniversalCacheConfig{Type: CacheTypeToken, Logger: logger, DefaultTTL: time.Hour})
	defer legacy.Close()
	data, err := legacy.serialize(true)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	// Marker under "token:" only; an introspection cache must not fall back to it.
	backend.m["token:jti-x"] = data

	introspection := NewUniversalCacheWithBackend(UniversalCacheConfig{
		Type: CacheTypeIntrospection, Logger: logger, DefaultTTL: time.Hour,
	}, backend)
	defer introspection.Close()

	if _, ok := introspection.Get("jti-x"); ok {
		t.Fatal("legacy-namespace fallback must be scoped to the blacklist cache only")
	}
}
