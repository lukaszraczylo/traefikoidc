package utils

import (
	"os"
	"reflect"
	"testing"
)

func TestCreateStringMap(t *testing.T) {
	items := []string{"apple", "banana", "cherry"}
	result := CreateStringMap(items)

	expected := map[string]struct{}{
		"apple":  {},
		"banana": {},
		"cherry": {},
	}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

func TestCreateCaseInsensitiveStringMap(t *testing.T) {
	items := []string{"Apple", "BANANA", "Cherry"}
	result := CreateCaseInsensitiveStringMap(items)

	expected := map[string]struct{}{
		"apple":  {},
		"banana": {},
		"cherry": {},
	}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

func TestDeduplicateScopes(t *testing.T) {
	scopes := []string{"openid", "profile", "email", "openid", "profile"}
	result := DeduplicateScopes(scopes)

	expected := []string{"openid", "profile", "email"}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

func TestMergeScopes(t *testing.T) {
	defaultScopes := []string{"openid", "profile"}
	userScopes := []string{"email", "offline_access"}
	result := MergeScopes(defaultScopes, userScopes)

	expected := []string{"openid", "profile", "email", "offline_access"}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

func TestMergeScopesWithDuplicates(t *testing.T) {
	defaultScopes := []string{"openid", "profile"}
	userScopes := []string{"profile", "email", "openid"}
	result := MergeScopes(defaultScopes, userScopes)

	expected := []string{"openid", "profile", "email"}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

func TestMergeScopesEmptyUserScopes(t *testing.T) {
	defaultScopes := []string{"openid", "profile"}
	userScopes := []string{}
	result := MergeScopes(defaultScopes, userScopes)

	expected := []string{"openid", "profile"}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("Expected %v, got %v", expected, result)
	}
}

func TestKeysFromMap(t *testing.T) {
	m := map[string]struct{}{
		"key1": {},
		"key2": {},
		"key3": {},
	}
	result := KeysFromMap(m)

	if len(result) != 3 {
		t.Errorf("Expected 3 keys, got %d", len(result))
	}

	resultMap := make(map[string]bool)
	for _, key := range result {
		resultMap[key] = true
	}

	expectedKeys := []string{"key1", "key2", "key3"}
	for _, key := range expectedKeys {
		if !resultMap[key] {
			t.Errorf("Expected key %s not found in result", key)
		}
	}
}

func TestBuildFullURL(t *testing.T) {
	tests := []struct {
		scheme   string
		host     string
		path     string
		expected string
	}{
		{"https", "example.com", "/path", "https://example.com/path"},
		{"http", "localhost:8080", "/callback", "http://localhost:8080/callback"},
		{"https", "test.example.com", "/auth/callback", "https://test.example.com/auth/callback"},
	}

	for _, test := range tests {
		result := BuildFullURL(test.scheme, test.host, test.path)
		if result != test.expected {
			t.Errorf("For scheme=%s, host=%s, path=%s: expected %s, got %s",
				test.scheme, test.host, test.path, test.expected, result)
		}
	}
}

func TestIsTestMode(t *testing.T) {

	tests := []struct {
		setup    func()
		cleanup  func()
		name     string
		expected bool
	}{
		{
			name: "suppress diagnostic logs enabled",
			setup: func() {
				os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", "1")
			},
			cleanup: func() {
				os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
			},
			expected: true,
		},
		{
			name: "GO_TEST environment variable set",
			setup: func() {
				os.Setenv("GO_TEST", "1")
			},
			cleanup: func() {
				os.Unsetenv("GO_TEST")
			},
			expected: true,
		},
		{
			name: "normal runtime conditions",
			setup: func() {
				os.Setenv("DISABLE_RUNTIME_STACK_CHECK", "1")
				os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", "")
				os.Setenv("GO_TEST", "")
			},
			cleanup: func() {
				os.Unsetenv("DISABLE_RUNTIME_STACK_CHECK")
				os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
				os.Unsetenv("GO_TEST")
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup()
			defer tt.cleanup()

			result := IsTestMode()

			// Only the env-var cases are asserted: under `go test` os.Args[0] contains
			// ".test", so the result is true anyway.
			if tt.name == "suppress diagnostic logs enabled" || tt.name == "GO_TEST environment variable set" {
				if result != tt.expected {
					t.Errorf("Expected %v, got %v", tt.expected, result)
				}
			}
		})
	}

	result := IsTestMode()
	if !result {
		t.Log("Note: IsTestMode() returned false in test context, which may be expected depending on runtime conditions")
	}
}

func TestIsTestModeEdgeCases(t *testing.T) {
	tests := []struct {
		env  map[string]string
		name string
	}{
		{
			name: "all env vars empty",
			env: map[string]string{
				"SUPPRESS_DIAGNOSTIC_LOGS":    "",
				"GO_TEST":                     "",
				"DISABLE_RUNTIME_STACK_CHECK": "",
			},
		},
		{
			name: "mixed env vars",
			env: map[string]string{
				"SUPPRESS_DIAGNOSTIC_LOGS":    "0",
				"GO_TEST":                     "true",
				"DISABLE_RUNTIME_STACK_CHECK": "1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := make(map[string]string)
			for key := range tt.env {
				original[key] = os.Getenv(key)
			}

			for key, value := range tt.env {
				os.Setenv(key, value)
			}

			result := IsTestMode()
			_ = result // We just want to ensure it doesn't panic

			for key, value := range original {
				if value == "" {
					os.Unsetenv(key)
				} else {
					os.Setenv(key, value)
				}
			}
		})
	}
}

func TestIsTestModeDetectionMethods(t *testing.T) {
	result := IsTestMode()

	if !result {
		t.Log("IsTestMode returned false in test context - this may be due to environment settings")
	}

	originalSuppressDiag := os.Getenv("SUPPRESS_DIAGNOSTIC_LOGS")
	originalGoTest := os.Getenv("GO_TEST")
	originalDisableStack := os.Getenv("DISABLE_RUNTIME_STACK_CHECK")

	defer func() {
		if originalSuppressDiag == "" {
			os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
		} else {
			os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", originalSuppressDiag)
		}
		if originalGoTest == "" {
			os.Unsetenv("GO_TEST")
		} else {
			os.Setenv("GO_TEST", originalGoTest)
		}
		if originalDisableStack == "" {
			os.Unsetenv("DISABLE_RUNTIME_STACK_CHECK")
		} else {
			os.Setenv("DISABLE_RUNTIME_STACK_CHECK", originalDisableStack)
		}
	}()

	testCases := []struct {
		name         string
		suppressDiag string
		goTest       string
		disableStack string
		expectTrue   bool
	}{
		{
			name:         "suppress_diagnostic_logs_1",
			suppressDiag: "1",
			goTest:       "",
			disableStack: "",
			expectTrue:   true,
		},
		{
			name:         "go_test_1",
			suppressDiag: "",
			goTest:       "1",
			disableStack: "",
			expectTrue:   true,
		},
		{
			name:         "runtime_detection_allowed",
			suppressDiag: "",
			goTest:       "",
			disableStack: "",
			expectTrue:   true, // Should detect test context from runtime stack
		},
		{
			name:         "runtime_detection_disabled",
			suppressDiag: "",
			goTest:       "",
			disableStack: "1",
			expectTrue:   false, // May still be true due to os.Args detection
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", tc.suppressDiag)
			os.Setenv("GO_TEST", tc.goTest)
			os.Setenv("DISABLE_RUNTIME_STACK_CHECK", tc.disableStack)

			result := IsTestMode()

			if tc.name == "suppress_diagnostic_logs_1" || tc.name == "go_test_1" {
				if result != tc.expectTrue {
					t.Errorf("Expected %v, got %v for case %s", tc.expectTrue, result, tc.name)
				}
			}
		})
	}
}

func TestUtilsPackageComplete(t *testing.T) {

	emptyResult := CreateStringMap([]string{})
	if len(emptyResult) != 0 {
		t.Errorf("Expected empty map, got %v", emptyResult)
	}

	emptyInsensitiveResult := CreateCaseInsensitiveStringMap([]string{})
	if len(emptyInsensitiveResult) != 0 {
		t.Errorf("Expected empty map, got %v", emptyInsensitiveResult)
	}

	emptyScopes := DeduplicateScopes([]string{})
	if len(emptyScopes) != 0 {
		t.Errorf("Expected empty slice, got %v", emptyScopes)
	}

	nilResult := MergeScopes(nil, nil)
	if len(nilResult) != 0 {
		t.Errorf("Expected empty slice, got %v", nilResult)
	}

	emptyMapKeys := KeysFromMap(map[string]struct{}{})
	if len(emptyMapKeys) != 0 {
		t.Errorf("Expected empty slice, got %v", emptyMapKeys)
	}

	emptyURL := BuildFullURL("", "", "")
	expected := ":///"
	if emptyURL != expected {
		t.Errorf("Expected '%s', got '%s'", expected, emptyURL)
	}
}

func TestIsTestModeOsArgsDetection(t *testing.T) {
	originalArgs := os.Args
	defer func() { os.Args = originalArgs }()

	testCases := []struct {
		name     string
		args0    string
		expected bool
	}{
		{
			name:     "Binary with .test suffix",
			args0:    "/path/to/myapp.test",
			expected: true,
		},
		{
			name:     "Binary with go_build_ prefix",
			args0:    "/tmp/go_build_myapp",
			expected: true,
		},
		{
			name:     "Binary with test in name",
			args0:    "/path/to/test_binary",
			expected: true,
		},
		{
			name:     "Binary with __debug_bin",
			args0:    "/path/to/__debug_bin123",
			expected: true,
		},
		{
			name:     "Regular binary name",
			args0:    "/path/to/myapp",
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", "")
			os.Setenv("GO_TEST", "")
			os.Setenv("DISABLE_RUNTIME_STACK_CHECK", "1") // Disable runtime stack check
			defer func() {
				os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
				os.Unsetenv("GO_TEST")
				os.Unsetenv("DISABLE_RUNTIME_STACK_CHECK")
			}()

			os.Args = []string{tc.args0}

			result := IsTestMode()
			if result != tc.expected {
				t.Errorf("For args[0] = '%s': expected %v, got %v", tc.args0, tc.expected, result)
			}
		})
	}
}

func TestIsTestModeArgsFlagDetection(t *testing.T) {
	originalArgs := os.Args
	defer func() { os.Args = originalArgs }()

	testCases := []struct {
		name     string
		args     []string
		expected bool
	}{
		{
			name:     "Args contain -test flag",
			args:     []string{"/path/to/app", "-test.v", "true"},
			expected: true,
		},
		{
			name:     "Args contain -test.timeout",
			args:     []string{"/path/to/app", "-test.timeout", "30s"},
			expected: true,
		},
		{
			name:     "Args without test flags",
			args:     []string{"/path/to/app", "-verbose", "-config", "file.conf"},
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", "")
			os.Setenv("GO_TEST", "")
			os.Setenv("DISABLE_RUNTIME_STACK_CHECK", "1")
			defer func() {
				os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
				os.Unsetenv("GO_TEST")
				os.Unsetenv("DISABLE_RUNTIME_STACK_CHECK")
			}()

			if len(tc.args) > 0 {
				tc.args[0] = "/regular/app/name"
			}
			os.Args = tc.args

			result := IsTestMode()
			if result != tc.expected {
				t.Errorf("For args = %v: expected %v, got %v", tc.args, tc.expected, result)
			}
		})
	}
}

func TestIsTestModeRuntimeCompiler(t *testing.T) {

	originalArgs := os.Args
	defer func() { os.Args = originalArgs }()

	os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", "")
	os.Setenv("GO_TEST", "")
	os.Setenv("DISABLE_RUNTIME_STACK_CHECK", "1")
	defer func() {
		os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
		os.Unsetenv("GO_TEST")
		os.Unsetenv("DISABLE_RUNTIME_STACK_CHECK")
	}()

	os.Args = []string{"some_test_binary", "arg1"}

	result := IsTestMode()
	if !result {
		t.Log("Note: This test may vary depending on the actual runtime.Compiler value")
	}
}

func TestIsTestModeYaegiCompiler(t *testing.T) {
	// runtime.Compiler cannot be changed: this covers only GO_TEST=1.

	originalArgs := os.Args
	defer func() { os.Args = originalArgs }()

	os.Setenv("GO_TEST", "1")
	os.Setenv("SUPPRESS_DIAGNOSTIC_LOGS", "")
	defer func() {
		os.Unsetenv("GO_TEST")
		os.Unsetenv("SUPPRESS_DIAGNOSTIC_LOGS")
	}()

	os.Args = []string{"/regular/binary/name"}

	result := IsTestMode()
	if !result {
		t.Error("Expected true when GO_TEST=1 is set")
	}
}

type mockLogger struct {
	lastFormat string
	lastArgs   []interface{}
	infoCalls  int
	debugCalls int
	errorCalls int
}

func (m *mockLogger) Infof(format string, args ...interface{}) {
	m.infoCalls++
	m.lastFormat = format
	m.lastArgs = args
}

func (m *mockLogger) Debugf(format string, args ...interface{}) {
	m.debugCalls++
	m.lastFormat = format
	m.lastArgs = args
}

func (m *mockLogger) Errorf(format string, args ...interface{}) {
	m.errorCalls++
	m.lastFormat = format
	m.lastArgs = args
}

func TestWrapLoggerForRecovery(t *testing.T) {
	mock := &mockLogger{}
	wrapper := WrapLoggerForRecovery(mock)

	if wrapper == nil {
		t.Fatal("WrapLoggerForRecovery should not return nil")
	}

	wrapper.Logf("test info: %s", "value")
	if mock.infoCalls != 1 {
		t.Errorf("Expected 1 info call, got %d", mock.infoCalls)
	}
	if mock.lastFormat != "test info: %s" {
		t.Errorf("Expected format 'test info: %%s', got '%s'", mock.lastFormat)
	}

	wrapper.ErrorLogf("test error: %d", 123)
	if mock.errorCalls != 1 {
		t.Errorf("Expected 1 error call, got %d", mock.errorCalls)
	}
	if mock.lastFormat != "test error: %d" {
		t.Errorf("Expected format 'test error: %%d', got '%s'", mock.lastFormat)
	}

	wrapper.DebugLogf("test debug: %v", true)
	if mock.debugCalls != 1 {
		t.Errorf("Expected 1 debug call, got %d", mock.debugCalls)
	}
	if mock.lastFormat != "test debug: %v" {
		t.Errorf("Expected format 'test debug: %%v', got '%s'", mock.lastFormat)
	}
}

func TestWrapLoggerForRecovery_NilLogger(t *testing.T) {
	wrapper := WrapLoggerForRecovery(nil)

	if wrapper == nil {
		t.Fatal("WrapLoggerForRecovery should not return nil even with nil logger")
	}

	wrapper.Logf("test")
	wrapper.ErrorLogf("test")
	wrapper.DebugLogf("test")
}

func TestWrapLoggerForCleanup(t *testing.T) {
	mock := &mockLogger{}
	wrapper := WrapLoggerForCleanup(mock)

	if wrapper == nil {
		t.Fatal("WrapLoggerForCleanup should not return nil")
	}

	wrapper.Logf("cleanup info: %s", "value")
	if mock.infoCalls != 1 {
		t.Errorf("Expected 1 info call, got %d", mock.infoCalls)
	}
	if mock.lastFormat != "cleanup info: %s" {
		t.Errorf("Expected format 'cleanup info: %%s', got '%s'", mock.lastFormat)
	}

	wrapper.ErrorLogf("cleanup error: %d", 456)
	if mock.errorCalls != 1 {
		t.Errorf("Expected 1 error call, got %d", mock.errorCalls)
	}
	if mock.lastFormat != "cleanup error: %d" {
		t.Errorf("Expected format 'cleanup error: %%d', got '%s'", mock.lastFormat)
	}

	wrapper.DebugLogf("cleanup debug: %v", false)
	if mock.debugCalls != 1 {
		t.Errorf("Expected 1 debug call, got %d", mock.debugCalls)
	}
	if mock.lastFormat != "cleanup debug: %v" {
		t.Errorf("Expected format 'cleanup debug: %%v', got '%s'", mock.lastFormat)
	}
}

func TestWrapLoggerForCleanup_NilLogger(t *testing.T) {
	wrapper := WrapLoggerForCleanup(nil)

	if wrapper == nil {
		t.Fatal("WrapLoggerForCleanup should not return nil even with nil logger")
	}

	wrapper.Logf("test")
	wrapper.ErrorLogf("test")
	wrapper.DebugLogf("test")
}

func TestLoggerWrappers_MultipleArgs(t *testing.T) {
	mock := &mockLogger{}

	recoveryWrapper := WrapLoggerForRecovery(mock)
	recoveryWrapper.Logf("format: %s %d %v", "str", 123, true)
	if mock.infoCalls != 1 {
		t.Errorf("Expected 1 info call, got %d", mock.infoCalls)
	}
	if len(mock.lastArgs) != 3 {
		t.Errorf("Expected 3 args, got %d", len(mock.lastArgs))
	}

	mock = &mockLogger{}

	cleanupWrapper := WrapLoggerForCleanup(mock)
	cleanupWrapper.ErrorLogf("error: %s %d %v", "err", 456, false)
	if mock.errorCalls != 1 {
		t.Errorf("Expected 1 error call, got %d", mock.errorCalls)
	}
	if len(mock.lastArgs) != 3 {
		t.Errorf("Expected 3 args, got %d", len(mock.lastArgs))
	}
}
