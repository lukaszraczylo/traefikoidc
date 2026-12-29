package traefikoidc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

// RateLimit is the sustained rate in requests per second, not only the burst.
func TestRateLimitConfigSetsSustainedRate(t *testing.T) {
	require := require.New(t)

	cfg := &Config{
		ProviderURL:          "https://accounts.google.com",
		ClientID:             "test-client",
		ClientSecret:         "test-secret",
		CallbackURL:          "/callback",
		SessionEncryptionKey: "this-is-a-valid-session-key-32b!",
		RateLimit:            50,
	}

	p, err := NewWithContext(context.Background(), cfg, nil, "test")
	require.NoError(err)
	defer p.Close()

	// The limiter rate is the configured value, with a matching burst.
	require.Equal(rate.Limit(50), p.limiter.Limit(),
		"sustained rate must equal configured RateLimit (was fixed at 1 rps)")
	require.Equal(50, p.limiter.Burst())
}
