package traefikoidc

import (
	"strings"
	"testing"
)

func TestGetMemoryOptimizations(t *testing.T) {
	// Reset first
	ResetGlobalMemoryOptimizations()

	opts1 := GetMemoryOptimizations()
	if opts1 == nil {
		t.Fatal("Expected GetMemoryOptimizations to return non-nil")
	}

	// Verify singleton behavior
	opts2 := GetMemoryOptimizations()
	if opts1 != opts2 {
		t.Error("Expected GetMemoryOptimizations to return the same instance")
	}

	// Verify components are initialized
	if opts1.bufferPool == nil {
		t.Error("Expected bufferPool to be initialized")
	}

	if opts1.gzipWriterPool == nil {
		t.Error("Expected gzipWriterPool to be initialized")
	}

	if opts1.gzipReaderPool == nil {
		t.Error("Expected gzipReaderPool to be initialized")
	}
}

func TestResetGlobalMemoryOptimizations(t *testing.T) {
	opts1 := GetMemoryOptimizations()
	if opts1 == nil {
		t.Fatal("Expected GetMemoryOptimizations to return non-nil")
	}

	ResetGlobalMemoryOptimizations()

	opts2 := GetMemoryOptimizations()
	if opts1 == opts2 {
		t.Error("Expected different instance after reset")
	}
}

func TestMemoryOptimizations_GetSingletonLogger(t *testing.T) {
	ResetGlobalMemoryOptimizations()
	opts := GetMemoryOptimizations()

	logger1 := opts.GetSingletonLogger("info")
	if logger1 == nil {
		t.Fatal("Expected GetSingletonLogger to return non-nil")
	}

	// Verify singleton behavior
	logger2 := opts.GetSingletonLogger("debug")
	if logger1 != logger2 {
		t.Error("Expected GetSingletonLogger to return the same instance")
	}
}

func TestCompressTokenOptimized_RoundTrip(t *testing.T) {
	original := strings.Repeat("repeating token payload ", 20)
	compressed, err := CompressTokenOptimized(original)
	if err != nil {
		t.Fatalf("compress: %v", err)
	}
	if len(compressed) >= len(original) {
		t.Fatalf("expected compression, got %d bytes from %d", len(compressed), len(original))
	}
	got, err := DecompressTokenOptimized(compressed)
	if err != nil || got != original {
		t.Fatalf("round trip = %q, %v", got, err)
	}
}

func TestSimplifiedSessionData_SetGetToken(t *testing.T) {
	session := NewSimplifiedSessionData()

	// Set a token
	session.SetToken("access_token", "test-token-value")

	// Get the token
	value, exists := session.GetToken("access_token")
	if !exists {
		t.Error("Expected token to exist")
	}

	if value != "test-token-value" {
		t.Errorf("Expected 'test-token-value', got '%s'", value)
	}

	// Get non-existent token
	_, exists = session.GetToken("non-existent")
	if exists {
		t.Error("Expected non-existent token to not exist")
	}
}

func TestSimplifiedSessionData_Clear(t *testing.T) {
	session := NewSimplifiedSessionData()

	// Add some data
	session.SetToken("access_token", "test-value")
	session.SetToken("refresh_token", "refresh-value")

	// Verify data exists
	if _, exists := session.GetToken("access_token"); !exists {
		t.Error("Expected token to exist before clear")
	}

	// Clear all data
	session.Clear()

	// Verify data is gone
	if _, exists := session.GetToken("access_token"); exists {
		t.Error("Expected token to not exist after clear")
	}

	if _, exists := session.GetToken("refresh_token"); exists {
		t.Error("Expected refresh token to not exist after clear")
	}
}

func TestSimplifiedSessionData_ConcurrentAccessRace(t *testing.T) {
	session := NewSimplifiedSessionData()

	// Concurrent writes
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(id int) {
			for j := 0; j < 100; j++ {
				key := "token_" + string(rune(id))
				value := "value_" + string(rune(j))
				session.SetToken(key, value)

				// Read back
				session.GetToken(key)
			}
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}

	// Clear should work after concurrent access
	session.Clear()
}
