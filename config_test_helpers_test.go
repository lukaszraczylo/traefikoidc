package traefikoidc

// Shared Config fixtures.

// r134ValidConfig returns a minimal Config that passes Validate(), for tests
// that mutate one field and assert the resulting accept/reject outcome.
func r134ValidConfig() *Config {
	return &Config{
		ProviderURL:          "https://provider.example.com",
		CallbackURL:          "/callback",
		ClientID:             "test-client",
		ClientSecret:         "test-secret",
		SessionEncryptionKey: "0123456789abcdef0123456789abcdef",
		RateLimit:            CreateConfig().RateLimit,
	}
}
