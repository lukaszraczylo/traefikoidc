package traefikoidc

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"testing"
	"time"
)

// An oversized sessionMaxAge would wrap time.Duration negative and lock everyone out, so Validate
// rejects it.
func TestConfigValidate_SessionMaxAgeUpperBound(t *testing.T) {
	base := func() *Config {
		c := CreateConfig()
		c.ProviderURL = "https://provider.example.com"
		c.ClientID = "test-client"
		c.ClientSecret = "test-secret"
		c.SessionEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		c.CallbackURL = "/callback"
		return c
	}

	if err := base().Validate(); err != nil {
		t.Fatalf("baseline config should validate: %v", err)
	}

	// About 317 years: overflows int64 nanoseconds.
	c := base()
	c.SessionMaxAge = 10_000_000_000
	err := c.Validate()
	if err == nil {
		t.Fatal("oversized sessionMaxAge must be rejected by Validate")
	}
}

// Updating an existing key at MaxSize must not evict another live entry.
func TestUniversalCache_UpdateAtMaxSizeDoesNotEvictLiveEntry(t *testing.T) {
	c := NewUniversalCache(UniversalCacheConfig{
		Type:           CacheTypeToken,
		MaxSize:        2,
		MaxMemoryBytes: 1 << 20,
	})
	defer c.Close()

	if err := c.SetLocal("B", "v2", time.Minute); err != nil {
		t.Fatalf("set B: %v", err)
	}
	if err := c.SetLocal("A", "v1", time.Minute); err != nil {
		t.Fatalf("set A: %v", err)
	}
	// Updating A is in place and must not evict B.
	if err := c.SetLocal("A", "v2", time.Minute); err != nil {
		t.Fatalf("update A: %v", err)
	}
	if got := c.Size(); got != 2 {
		t.Fatalf("Size()=%d, want 2 (in-place update evicted a live entry)", got)
	}
	if _, ok := c.GetLocal("B"); !ok {
		t.Fatal("B was evicted by the in-place update of A")
	}
}

// The DCR URI metadata fields must be absolute http(s) URLs.
func TestDCR_BuildRegistrationRequest_ValidatesURIMetadata(t *testing.T) {
	base := func() *DynamicClientRegistrationConfig {
		return &DynamicClientRegistrationConfig{
			ClientMetadata: &ClientRegistrationMetadata{
				RedirectURIs: []string{"https://app.example.com/callback"},
			},
		}
	}

	// relative jwks_uri
	cfg := base()
	cfg.ClientMetadata.JWKSURI = "example.com/keys"
	if _, err := NewDynamicClientRegistrar(nil, nil, cfg, "").buildRegistrationRequest(); err == nil {
		t.Fatal("relative jwks_uri must be rejected as a non-absolute URL")
	}

	// javascript: client_uri
	cfg = base()
	cfg.ClientMetadata.ClientURI = "javascript:alert(1)"
	if _, err := NewDynamicClientRegistrar(nil, nil, cfg, "").buildRegistrationRequest(); err == nil {
		t.Fatal("javascript: client_uri must be rejected")
	}

	// A valid full set.
	cfg = base()
	cfg.ClientMetadata.LogoURI = "https://app.example.com/logo.png"
	cfg.ClientMetadata.TOSURI = "https://app.example.com/tos"
	if _, err := NewDynamicClientRegistrar(nil, nil, cfg, "").buildRegistrationRequest(); err != nil {
		t.Fatalf("valid URI metadata should be accepted: %v", err)
	}
}

// A gzip round-trip returns the exact bytes.
func TestDecompressTokenInternal_RoundTrip(t *testing.T) {
	original := "header.payload.signature-part-with-extra-length"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(original)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	compressed := base64.StdEncoding.EncodeToString(buf.Bytes())
	if got := decompressToken(compressed); got != original {
		t.Fatalf("decompress round-trip mismatch:\n got %q\nwant %q", got, original)
	}
}
