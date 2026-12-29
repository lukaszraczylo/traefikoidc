package traefikoidc

import (
	"strings"
	"testing"
	"time"
)

// A groups or roles claim given as a single string is accepted.
func TestExtractGroupsRolesSingleString(t *testing.T) {
	oidc := &TraefikOidc{
		groupClaimName: "groups",
		roleClaimName:  "roles",
		logger:         NewLogger(DefaultLogLevel),
	}

	groups, roles, err := oidc.extractGroupsAndRolesFromClaims(map[string]interface{}{
		"groups": "domain_users",         // single string
		"roles":  []interface{}{"admin"}, // array form still works
	})
	if err != nil {
		t.Fatalf("single-string groups claim should be accepted, got: %v", err)
	}
	if len(groups) != 1 || groups[0] != "domain_users" {
		t.Fatalf("groups = %v, want [domain_users]", groups)
	}
	if len(roles) != 1 || roles[0] != "admin" {
		t.Fatalf("roles = %v, want [admin]", roles)
	}
}

// A memory update whose net growth fits the limit evicts nothing.
func TestUniversalCacheMemoryUpdateDoesNotOverEvict(t *testing.T) {
	cache := NewUniversalCache(UniversalCacheConfig{
		Type:           CacheTypeMetadata,
		DefaultTTL:     time.Hour,
		MaxSize:        1000,
		MaxMemoryBytes: 100,
		Logger:         NewLogger(DefaultLogLevel),
	})
	defer cache.Close()

	live := strings.Repeat("L", 49) // size 49
	xold := strings.Repeat("x", 50) // size 50 -> total 99
	xnew := strings.Repeat("X", 51) // size 51, net growth +1 -> total 100 (fits)

	cache.Set("live", live, time.Hour) // oldest
	cache.Set("x", xold, time.Hour)
	cache.Set("x", xnew, time.Hour)

	if _, ok := cache.Get("live"); !ok {
		t.Fatalf("live entry was evicted by a net-fitting update (over-eviction on growth)")
	}
	if v, ok := cache.Get("x"); !ok || v != xnew {
		t.Fatalf("updated entry should be present with the new value")
	}
}
