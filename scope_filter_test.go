package traefikoidc

import (
	"reflect"
	"testing"
)

type mockScopeFilterLogger struct {
	debugMessages []string
	infoMessages  []string
	errorMessages []string
}

func (l *mockScopeFilterLogger) Debugf(format string, args ...interface{}) {
	l.debugMessages = append(l.debugMessages, format)
}

func (l *mockScopeFilterLogger) Infof(format string, args ...interface{}) {
	l.infoMessages = append(l.infoMessages, format)
}

func (l *mockScopeFilterLogger) Errorf(format string, args ...interface{}) {
	l.errorMessages = append(l.errorMessages, format)
}

func TestNewScopeFilter(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	if filter == nil {
		t.Fatal("Expected ScopeFilter to be created, got nil")
	}

	if filter.logger == nil {
		t.Error("Logger not set in ScopeFilter")
	}
}

func TestFilterSupportedScopes_AllSupported(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email"}
	supported := []string{"openid", "profile", "email", "address", "phone"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}

	if len(logger.debugMessages) == 0 {
		t.Error("Expected debug messages to be logged")
	}

	if len(logger.infoMessages) > 0 {
		t.Error("Expected no info messages when all scopes supported")
	}
}

func TestFilterSupportedScopes_SomeFiltered(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email", "offline_access", "custom_scope"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://gitlab.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}

	for _, scope := range result {
		if scope == "offline_access" || scope == "custom_scope" {
			t.Errorf("Scope '%s' should have been filtered out", scope)
		}
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message about filtered scopes")
	}

	if len(logger.debugMessages) < 2 {
		t.Error("Expected debug messages about provider supported scopes and final result")
	}
}

func TestFilterSupportedScopes_AllFiltered(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"custom_scope1", "custom_scope2", "unsupported"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected fallback to %v, got %v", expected, result)
	}

	if len(logger.infoMessages) < 2 {
		t.Error("Expected info messages when all scopes filtered")
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message about filtered scopes")
	}
}

func TestFilterSupportedScopes_NoSupportedScopes(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email", "offline_access"}
	supported := []string{} // Empty supported list (backward compatibility)
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	if !reflect.DeepEqual(result, requested) {
		t.Errorf("Expected all requested scopes %v, got %v", requested, result)
	}

	if len(logger.debugMessages) == 0 {
		t.Error("Expected debug message about no scopes_supported")
	}

	if len(logger.infoMessages) > 0 {
		t.Error("Expected no info messages when no supported scopes provided")
	}
}

func TestFilterSupportedScopes_EmptyRequested(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected fallback to %v when requested empty, got %v", expected, result)
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message when no scopes requested")
	}
}

// Duplicates in the request are preserved.
func TestFilterSupportedScopes_DuplicateScopes(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "openid", "email"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "openid", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v (preserving duplicates), got %v", expected, result)
	}
}

// Whitespace around scopes is trimmed.
func TestFilterSupportedScopes_WhitespaceHandling(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{" openid ", "profile", " email"}
	supported := []string{"openid", "profile", "email", "phone"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected trimmed scopes %v, got %v", expected, result)
	}
}

// Empty strings are dropped.
func TestFilterSupportedScopes_EmptyStrings(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "", "profile", "  ", "email"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v (without empty strings), got %v", expected, result)
	}
}

// Scope case is preserved.
func TestFilterSupportedScopes_CasePreservation(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"OpenID", "Profile", "Email"}
	supported := []string{"OpenID", "Profile", "Email"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"OpenID", "Profile", "Email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected case-preserved %v, got %v", expected, result)
	}
}

// Matching is case-sensitive.
func TestFilterSupportedScopes_CaseSensitiveMatching(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "Profile", "EMAIL"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	// Profile and EMAIL do not match the lowercase supported entries.
	expected := []string{"openid"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected case-sensitive filtering %v, got %v", expected, result)
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message about filtered scopes due to case mismatch")
	}
}

// Request order is preserved.
func TestFilterSupportedScopes_OrderPreservation(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"email", "profile", "openid", "phone"}
	supported := []string{"openid", "profile", "email", "phone", "address"}
	providerURL := "https://auth.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"email", "profile", "openid", "phone"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected order-preserved %v, got %v", expected, result)
	}
}

// GitLab rejects offline_access.
func TestFilterSupportedScopes_GitLabScenario(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	// GitLab does not support offline_access.
	requested := []string{"openid", "profile", "email", "offline_access"}
	supported := []string{"openid", "profile", "email", "read_user", "read_api"}
	providerURL := "https://gitlab.example.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v (without offline_access), got %v", expected, result)
	}

	for _, scope := range result {
		if scope == "offline_access" {
			t.Error("offline_access should have been filtered out for GitLab")
		}
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message about offline_access being filtered")
	}
}

// TestFilterSupportedScopes_GoogleScenario simulates Google's scope handling
func TestFilterSupportedScopes_GoogleScenario(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	// Google supports these standard scopes
	requested := []string{"openid", "profile", "email"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://accounts.google.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}

	if len(logger.infoMessages) > 0 {
		t.Error("Expected no filtering for standard Google scopes")
	}
}

// TestFilterSupportedScopes_AzureScenario simulates Azure's scope handling
func TestFilterSupportedScopes_AzureScenario(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	// Azure supports offline_access and OIDC scopes
	requested := []string{"openid", "profile", "email", "offline_access"}
	supported := []string{"openid", "profile", "email", "offline_access"}
	providerURL := "https://login.microsoftonline.com/tenant"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email", "offline_access"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v (including offline_access), got %v", expected, result)
	}

	if len(logger.infoMessages) > 0 {
		t.Error("Expected no filtering for standard Azure scopes with offline_access")
	}
}

// TestFilterSupportedScopes_GenericWithFiltering simulates generic provider with filtering
func TestFilterSupportedScopes_GenericWithFiltering(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email", "offline_access", "custom:scope"}
	supported := []string{"openid", "profile", "email", "custom:scope"}
	providerURL := "https://auth.custom-provider.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email", "custom:scope"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v (without offline_access), got %v", expected, result)
	}

	for _, scope := range result {
		if scope == "offline_access" {
			t.Error("offline_access should have been filtered for this provider")
		}
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message about filtered offline_access")
	}
}

// TestFilterSupportedScopes_MultipleProviderURLs tests different provider URLs
func TestFilterSupportedScopes_MultipleProviderURLs(t *testing.T) {
	tests := []struct {
		name        string
		providerURL string
		requested   []string
		supported   []string
		expected    []string
	}{
		{
			name:        "GitLab.com",
			providerURL: "https://gitlab.com",
			requested:   []string{"openid", "offline_access"},
			supported:   []string{"openid"},
			expected:    []string{"openid"},
		},
		{
			name:        "Self-hosted GitLab",
			providerURL: "https://gitlab.example.com",
			requested:   []string{"openid", "profile", "offline_access"},
			supported:   []string{"openid", "profile"},
			expected:    []string{"openid", "profile"},
		},
		{
			name:        "Keycloak",
			providerURL: "https://keycloak.example.com/realms/master",
			requested:   []string{"openid", "profile", "email"},
			supported:   []string{"openid", "profile", "email", "offline_access"},
			expected:    []string{"openid", "profile", "email"},
		},
		{
			name:        "Auth0",
			providerURL: "https://tenant.auth0.com",
			requested:   []string{"openid", "profile", "offline_access"},
			supported:   []string{"openid", "profile", "offline_access"},
			expected:    []string{"openid", "profile", "offline_access"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := &mockScopeFilterLogger{}
			filter := NewScopeFilter(logger)

			result := filter.FilterSupportedScopes(tt.requested, tt.supported, tt.providerURL)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("Expected %v, got %v", tt.expected, result)
			}
		})
	}
}

// TestEnsureOpenIDScope_Present tests when openid is already present
func TestEnsureOpenIDScope_Present(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	scopes := []string{"openid", "profile", "email"}
	result := filter.EnsureOpenIDScope(scopes)

	if !reflect.DeepEqual(result, scopes) {
		t.Errorf("Expected scopes unchanged %v, got %v", scopes, result)
	}

	// Should not log anything (openid already present)
	if len(logger.debugMessages) > 0 {
		t.Error("Expected no debug messages when openid already present")
	}
}

// TestEnsureOpenIDScope_Missing tests when openid needs to be added
func TestEnsureOpenIDScope_Missing(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	scopes := []string{"profile", "email"}
	result := filter.EnsureOpenIDScope(scopes)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected openid prepended %v, got %v", expected, result)
	}

	if len(logger.debugMessages) == 0 {
		t.Error("Expected debug message about adding openid scope")
	}
}

// TestEnsureOpenIDScope_Empty tests with empty scopes list
func TestEnsureOpenIDScope_Empty(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	scopes := []string{}
	result := filter.EnsureOpenIDScope(scopes)

	expected := []string{"openid"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}

	if len(logger.debugMessages) == 0 {
		t.Error("Expected debug message about adding openid scope")
	}
}

// TestEnsureOpenIDScope_Nil tests with nil scopes list
func TestEnsureOpenIDScope_Nil(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	var scopes []string // nil slice
	result := filter.EnsureOpenIDScope(scopes)

	expected := []string{"openid"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

// TestEnsureOpenIDScope_CaseVariations tests that case matters for openid detection
func TestEnsureOpenIDScope_CaseVariations(t *testing.T) {
	tests := []struct {
		name     string
		scopes   []string
		expected []string
	}{
		{
			name:     "Lowercase openid",
			scopes:   []string{"openid", "profile"},
			expected: []string{"openid", "profile"},
		},
		{
			name:     "Mixed case OpenID (should add lowercase)",
			scopes:   []string{"OpenID", "profile"},
			expected: []string{"openid", "OpenID", "profile"},
		},
		{
			name:     "OPENID uppercase (should add lowercase)",
			scopes:   []string{"OPENID", "profile"},
			expected: []string{"openid", "OPENID", "profile"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := &mockScopeFilterLogger{}
			filter := NewScopeFilter(logger)

			result := filter.EnsureOpenIDScope(tt.scopes)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("Expected %v, got %v", tt.expected, result)
			}
		})
	}
}

// TestFilterSupportedScopes_IntegrationScenario tests realistic end-to-end scenario
func TestFilterSupportedScopes_IntegrationScenario(t *testing.T) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	// Simulate: User configures plugin with these scopes
	requested := []string{"openid", "profile", "email", "offline_access", "custom_claim"}

	// Provider discovery returns these supported scopes
	supported := []string{"openid", "profile", "email", "read_user"}

	providerURL := "https://gitlab.company.com"

	result := filter.FilterSupportedScopes(requested, supported, providerURL)

	expected := []string{"openid", "profile", "email"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}

	if len(logger.infoMessages) == 0 {
		t.Error("Expected info message about filtered scopes")
	}

	if len(logger.debugMessages) < 2 {
		t.Error("Expected debug messages about supported scopes and final result")
	}

	for _, scope := range result {
		if scope == "offline_access" || scope == "custom_claim" {
			t.Errorf("Scope '%s' should have been filtered out", scope)
		}
	}
}

// TestFilterSupportedScopes_LoggingBehavior tests comprehensive logging scenarios
func TestFilterSupportedScopes_LoggingBehavior(t *testing.T) {
	tests := []struct {
		name            string
		requested       []string
		supported       []string
		expectDebugOnly bool
		expectInfoLog   bool
	}{
		{
			name:            "All supported - debug only",
			requested:       []string{"openid", "profile"},
			supported:       []string{"openid", "profile", "email"},
			expectDebugOnly: true,
		},
		{
			name:          "Some filtered - info + debug",
			requested:     []string{"openid", "offline_access"},
			supported:     []string{"openid"},
			expectInfoLog: true,
		},
		{
			name:          "All filtered - info + debug",
			requested:     []string{"custom1", "custom2"},
			supported:     []string{"openid"},
			expectInfoLog: true,
		},
		{
			name:            "No supported scopes - debug only",
			requested:       []string{"openid"},
			supported:       []string{},
			expectDebugOnly: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := &mockScopeFilterLogger{}
			filter := NewScopeFilter(logger)

			filter.FilterSupportedScopes(tt.requested, tt.supported, "https://example.com")

			hasDebug := len(logger.debugMessages) > 0
			hasInfo := len(logger.infoMessages) > 0

			if tt.expectDebugOnly && (!hasDebug || hasInfo) {
				t.Errorf("Expected only debug logs, got debug=%v info=%v",
					hasDebug, hasInfo)
			}

			if tt.expectInfoLog && !hasInfo {
				t.Error("Expected info log but didn't get one")
			}
		})
	}
}

func BenchmarkFilterSupportedScopes_AllSupported(b *testing.B) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email", "phone"}
	supported := []string{"openid", "profile", "email", "phone", "address"}
	providerURL := "https://example.com"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		filter.FilterSupportedScopes(requested, supported, providerURL)
	}
}

func BenchmarkFilterSupportedScopes_SomeFiltered(b *testing.B) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email", "offline_access", "custom"}
	supported := []string{"openid", "profile", "email"}
	providerURL := "https://example.com"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		filter.FilterSupportedScopes(requested, supported, providerURL)
	}
}

func BenchmarkFilterSupportedScopes_NoSupported(b *testing.B) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	requested := []string{"openid", "profile", "email", "offline_access"}
	supported := []string{}
	providerURL := "https://example.com"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		filter.FilterSupportedScopes(requested, supported, providerURL)
	}
}

func BenchmarkEnsureOpenIDScope_Present(b *testing.B) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	scopes := []string{"openid", "profile", "email"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		filter.EnsureOpenIDScope(scopes)
	}
}

func BenchmarkEnsureOpenIDScope_Missing(b *testing.B) {
	logger := &mockScopeFilterLogger{}
	filter := NewScopeFilter(logger)

	scopes := []string{"profile", "email"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		filter.EnsureOpenIDScope(scopes)
	}
}
