package traefikoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
)

// validateAlgKeyMatch rejects RSA keys under 2048 bits (RFC 7518 3.3) with a sentinel error
// matchable by errors.Is.
func TestValidateAlgKeyMatch_RejectsRSAKeyUnder2048Bits(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("failed to generate 1024-bit test RSA key: %v", err)
	}

	err = validateAlgKeyMatch("RS256", key)
	if err == nil {
		t.Fatal("a 1024-bit RSA key must be rejected for RS256, got nil error")
	}
	if !errors.Is(err, ErrRSAKeyTooSmall) {
		t.Fatalf("error must wrap ErrRSAKeyTooSmall so callers can match it with errors.Is, got: %v", err)
	}
	const wantSubstring = "requires an RSA key of at least 2048 bits"
	if !strings.Contains(err.Error(), wantSubstring) {
		t.Fatalf("error message must state the requirement (%q), got: %v", wantSubstring, err)
	}
}

// A 2048-bit key is accepted.
func TestValidateAlgKeyMatch_Accepts2048BitRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate 2048-bit test RSA key: %v", err)
	}
	if err := validateAlgKeyMatch("RS256", key); err != nil {
		t.Fatalf("a 2048-bit RSA key must be accepted for RS256, got: %v", err)
	}
}
