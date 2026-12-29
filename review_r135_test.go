package traefikoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

// With DCR and no static clientID the registrar provisions the secret, so introspection and
// opaque-token checks must not require it.
func TestValidate_IntrospectionOrOpaqueWithDCR_RequiresNoStaticSecret(t *testing.T) {
	c := r134ValidConfig()
	c.ClientID = ""
	c.ClientSecret = ""
	c.RateLimit = CreateConfig().RateLimit
	c.DynamicClientRegistration = &DynamicClientRegistrationConfig{Enabled: true}
	c.AllowOpaqueTokens = true

	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid DCR + opaque-token config, got %v", err)
	}

	// Without DCR it is still required.
	c2 := r134ValidConfig()
	c2.ClientSecret = ""
	c2.AllowOpaqueTokens = true
	if err := c2.Validate(); err == nil {
		t.Fatal("expected clientSecret to be required for opaque-token introspection without DCR")
	}
}

// Client-assertion RSA keys under 2048 bits are rejected at construction (RFC 7518 3.3).
func TestNewClientAssertionSigner_RejectsWeakRSAKey(t *testing.T) {
	for _, bits := range []int{1024, 1536} {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatalf("keygen(%d): %v", bits, err)
		}
		der := x509.MarshalPKCS1PrivateKey(k)
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
		if _, err := NewClientAssertionSigner(pemBytes, "RS256", "kid-1"); err == nil {
			t.Fatalf("expected %d-bit RSA key to be rejected, but it was accepted", bits)
		}
	}

	strong, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("keygen(2048): %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(strong)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	if _, err := NewClientAssertionSigner(pemBytes, "RS256", "kid-1"); err != nil {
		t.Fatalf("expected 2048-bit RSA key to be accepted, got %v", err)
	}
}
