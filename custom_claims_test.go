//go:build !yaegi

package traefikoidc

import (
	"testing"
)

// With no custom claim names configured, "roles" and "groups" are used.
func TestCustomClaimNames_DefaultBehavior(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "roles"
	ts.tOidc.groupClaimName = "groups"

	claims := map[string]interface{}{
		"groups": []interface{}{"admin", "users"},
		"roles":  []interface{}{"editor", "viewer"},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !stringSliceEqual(groups, []string{"admin", "users"}) {
		t.Errorf("Expected groups [admin users], got %v", groups)
	}

	if !stringSliceEqual(roles, []string{"editor", "viewer"}) {
		t.Errorf("Expected roles [editor viewer], got %v", roles)
	}
}

func TestCustomClaimNames_Auth0Namespaced(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "https://myapp.com/roles"
	ts.tOidc.groupClaimName = "https://myapp.com/groups"

	claims := map[string]interface{}{
		"https://myapp.com/groups": []interface{}{"admin", "users"},
		"https://myapp.com/roles":  []interface{}{"editor", "viewer"},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !stringSliceEqual(groups, []string{"admin", "users"}) {
		t.Errorf("Expected groups [admin users], got %v", groups)
	}

	if !stringSliceEqual(roles, []string{"editor", "viewer"}) {
		t.Errorf("Expected roles [editor viewer], got %v", roles)
	}
}

// Custom simple claim names.
func TestCustomClaimNames_CustomSimpleNames(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "user_roles"
	ts.tOidc.groupClaimName = "user_groups"

	claims := map[string]interface{}{
		"user_groups": []interface{}{"engineering", "product"},
		"user_roles":  []interface{}{"developer", "manager"},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !stringSliceEqual(groups, []string{"engineering", "product"}) {
		t.Errorf("Expected groups [engineering product], got %v", groups)
	}

	if !stringSliceEqual(roles, []string{"developer", "manager"}) {
		t.Errorf("Expected roles [developer manager], got %v", roles)
	}
}

func TestCustomClaimNames_MissingClaims(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "custom_roles"
	ts.tOidc.groupClaimName = "custom_groups"

	claims := map[string]interface{}{
		"sub":   "user123",
		"email": "user@example.com",
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	// Missing claims give empty slices, not an error.
	if len(groups) != 0 {
		t.Errorf("Expected empty groups, got %v", groups)
	}

	if len(roles) != 0 {
		t.Errorf("Expected empty roles, got %v", roles)
	}
}

func TestCustomClaimNames_MalformedRoleClaim(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "custom_roles"

	// A single string counts as a one-element list, so "malformed" means a non-string scalar.
	claims := map[string]interface{}{
		"custom_roles": 12345,
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Fatalf("Expected no error for malformed role claim, got %v", err)
	}
	if len(groups) != 0 || len(roles) != 0 {
		t.Errorf("Expected empty groups and roles for a malformed (numeric) role claim, got groups=%v roles=%v", groups, roles)
	}
}

func TestCustomClaimNames_MalformedGroupClaim(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.groupClaimName = "custom_groups"

	claims := map[string]interface{}{
		"custom_groups": 12345, // Not an array
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Fatalf("Expected no error for malformed group claim, got %v", err)
	}
	if len(groups) != 0 || len(roles) != 0 {
		t.Errorf("Expected empty groups and roles for a malformed (numeric) group claim, got groups=%v roles=%v", groups, roles)
	}
}

// Only the role claim name is customized.
func TestCustomClaimNames_OnlyRoleCustomized(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "https://myapp.com/roles"
	ts.tOidc.groupClaimName = "groups" // default

	claims := map[string]interface{}{
		"groups":                  []interface{}{"admin"},
		"https://myapp.com/roles": []interface{}{"editor"},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !stringSliceEqual(groups, []string{"admin"}) {
		t.Errorf("Expected groups [admin], got %v", groups)
	}

	if !stringSliceEqual(roles, []string{"editor"}) {
		t.Errorf("Expected roles [editor], got %v", roles)
	}
}

// Only the group claim name is customized.
func TestCustomClaimNames_OnlyGroupCustomized(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "roles" // default
	ts.tOidc.groupClaimName = "https://myapp.com/groups"

	claims := map[string]interface{}{
		"roles":                    []interface{}{"viewer"},
		"https://myapp.com/groups": []interface{}{"users"},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !stringSliceEqual(groups, []string{"users"}) {
		t.Errorf("Expected groups [users], got %v", groups)
	}

	if !stringSliceEqual(roles, []string{"viewer"}) {
		t.Errorf("Expected roles [viewer], got %v", roles)
	}
}

func TestCustomClaimNames_EmptyArrays(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "https://myapp.com/roles"
	ts.tOidc.groupClaimName = "https://myapp.com/groups"

	claims := map[string]interface{}{
		"https://myapp.com/groups": []interface{}{},
		"https://myapp.com/roles":  []interface{}{},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if len(groups) != 0 {
		t.Errorf("Expected empty groups, got %v", groups)
	}

	if len(roles) != 0 {
		t.Errorf("Expected empty roles, got %v", roles)
	}
}

func TestCustomClaimNames_NonStringInRoleArray(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.roleClaimName = "custom_roles"

	claims := map[string]interface{}{
		"custom_roles": []interface{}{"role1", 12345, "role2", true},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	_, roles, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	// Strings are kept and numbers stringified; only non-scalars are dropped.
	if !stringSliceEqual(roles, []string{"role1", "12345", "role2"}) {
		t.Errorf("Expected roles [role1 12345 role2], got %v", roles)
	}
}

func TestCustomClaimNames_NonStringInGroupArray(t *testing.T) {
	ts := NewTestSuite(t)
	ts.Setup()

	ts.tOidc.groupClaimName = "custom_groups"

	claims := map[string]interface{}{
		"custom_groups": []interface{}{"group1", nil, "group2", 3.14},
	}

	token, err := createTestJWT(ts.rsaPrivateKey, "RS256", "test-key-id", claims)
	if err != nil {
		t.Fatalf("Failed to create test token: %v", err)
	}

	groups, _, err := ts.tOidc.extractGroupsAndRoles(token)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	// Strings are kept and numbers stringified; only non-scalars are dropped.
	if !stringSliceEqual(groups, []string{"group1", "group2", "3.14"}) {
		t.Errorf("Expected groups [group1 group2 3.14], got %v", groups)
	}
}
