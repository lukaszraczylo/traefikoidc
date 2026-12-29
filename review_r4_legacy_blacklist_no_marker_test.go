package traefikoidc

// Markers written by v0.8.17 and earlier are the 4 bytes `true` without the 0x01 type byte, and
// must still be honored.

import (
	"context"
	"testing"
	"time"
)

// The 4-byte pre-marker encoding is still blacklisted.
func TestR4_LegacyBlacklistMarker_HonoursPreMarkerEncoding(t *testing.T) {
	shared := &r4SharedBackend{m: map[string][]byte{}}
	logger := NewLogger("error")

	blacklistCache := NewUniversalCacheWithBackend(newBlacklistCacheConfig(logger), shared)
	defer blacklistCache.Close()

	legacyKey := "pre-117-revoked-jti"
	// json.Marshal(true) with no marker byte.
	preMarkerData := []byte("true")
	if err := shared.Set(context.Background(), legacyBlacklistPrefix+legacyKey, preMarkerData, time.Hour); err != nil {
		t.Fatalf("simulated pre-#117 legacy write failed: %v", err)
	}

	value, found := blacklistCache.Get(legacyKey)
	if !found {
		t.Fatalf("a pre-#117 legacy marker (raw %q, no type-marker byte) must still be found as blacklisted", preMarkerData)
	}
	if value != true {
		t.Fatalf("Get(%q) = %v, want true", legacyKey, value)
	}
}
