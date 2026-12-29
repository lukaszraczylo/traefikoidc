package traefikoidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A loopback providerURL (local or sidecar IdP) sets allowLoopbackHosts, so validateHost accepts
// localhost and loopback hosts instead of returning an empty auth URL that loops forever (issue
// #154). Link-local, multicast and cloud-metadata hosts stay blocked, and allowPrivateIPAddresses
// remains a separate gate.

// Every literal form of loopback that validateHost must recognize; all of 127.0.0.0/8 counts.
var issue154LoopbackHosts = []string{
	"localhost",
	"localhost:8080",
	"LOCALHOST",
	"127.0.0.1",
	"127.0.0.1:8080",
	"[::1]:8080",
	"127.0.0.2:9000",
}

// allowLoopbackHosts=true accepts every loopback form.
func TestIssue154ValidateHostLoopbackAllowed(t *testing.T) {
	middleware := createMinimalMiddleware()
	middleware.allowLoopbackHosts = true

	for _, host := range issue154LoopbackHosts {
		t.Run(host, func(t *testing.T) {
			if err := middleware.validateHost(host); err != nil {
				t.Fatalf("validateHost(%q) with allowLoopbackHosts=true must succeed, got: %v", host, err)
			}
		})
	}
}

// The default blocks every loopback form. Only a non-nil error is asserted, since error text
// differs between forms.
func TestIssue154ValidateHostLoopbackDefaultBlocked(t *testing.T) {
	middleware := createMinimalMiddleware() // allowLoopbackHosts left at zero value (false)

	for _, host := range issue154LoopbackHosts {
		t.Run(host, func(t *testing.T) {
			if err := middleware.validateHost(host); err == nil {
				t.Fatalf("validateHost(%q) with default allowLoopbackHosts must still be rejected", host)
			}
		})
	}
}

// allowLoopbackHosts must not widen SSRF: metadata, link-local, multicast and unspecified
// addresses stay blocked.
func TestIssue154SecurityEnvelopeWithLoopbackAllowed(t *testing.T) {
	middleware := createMinimalMiddleware()
	middleware.allowLoopbackHosts = true

	cases := []struct {
		name       string
		host       string
		wantSubstr string
	}{
		{"AWS/GCP metadata IP", "169.254.169.254", "loopback/link-local"},
		{"AWS/GCP metadata IP with port", "169.254.169.254:80", "loopback/link-local"},
		{"GCP metadata hostname", "metadata.google.internal", "dangerous hostname"},
		{"GCP metadata hostname with port", "metadata.google.internal:80", "dangerous hostname"},
		{"IPv6 link-local", "[fe80::1]:80", "loopback/link-local"},
		{"IPv4 link-local multicast", "224.0.0.1", "loopback/link-local"},
		{"unspecified IPv4", "0.0.0.0", "unspecified or multicast"},
		{"unspecified IPv6 with port", "[::]:80", "unspecified or multicast"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := middleware.validateHost(tc.host)
			if err == nil {
				t.Fatalf("validateHost(%q) must still be rejected with allowLoopbackHosts=true", tc.host)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("validateHost(%q) error = %q, want substring %q", tc.host, err.Error(), tc.wantSubstr)
			}
		})
	}
}

// allowLoopbackHosts does not open RFC 1918 ranges.
func TestIssue154PrivateIPIndependence(t *testing.T) {
	middleware := createMinimalMiddleware()
	middleware.allowLoopbackHosts = true
	middleware.allowPrivateIPAddresses = false

	privateHosts := []string{"10.0.0.5", "192.168.1.10", "172.16.0.1"}
	for _, host := range privateHosts {
		t.Run(host, func(t *testing.T) {
			err := middleware.validateHost(host)
			if err == nil {
				t.Fatalf("validateHost(%q) must be rejected when allowPrivateIPAddresses=false", host)
			}
			if !strings.Contains(err.Error(), "private/internal") {
				t.Fatalf("validateHost(%q) error = %q, want substring %q", host, err.Error(), "private/internal")
			}
		})
	}
}

// isLoopbackProviderURL, including malformed input.
func TestIssue154IsLoopbackProviderURL(t *testing.T) {
	cases := []struct {
		name        string
		providerURL string
		want        bool
	}{
		{"http localhost with port", "http://localhost:8080", true},
		{"http loopback IPv4 with port", "http://127.0.0.1:9000", true},
		{"http loopback IPv6 with port", "http://[::1]:9000", true},
		{"https localhost uppercase", "https://LOCALHOST:9000", true},
		{"https real remote provider", "https://accounts.google.com", false},
		{"https another remote provider", "https://idp.example.com", false},
		{"empty string", "", false},
		{"malformed URL must not panic", "://garbage", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isLoopbackProviderURL(tc.providerURL)
			if got != tc.want {
				t.Fatalf("isLoopbackProviderURL(%q) = %v, want %v", tc.providerURL, got, tc.want)
			}
		})
	}
}

// With the flag a loopback authURL builds a redirect URL; without it buildAuthURL returns "".
func TestIssue154BuildAuthURLLoopbackProvider(t *testing.T) {
	t.Run("allowLoopbackHosts=true builds a real auth URL", func(t *testing.T) {
		middleware := createMinimalMiddleware()
		middleware.allowLoopbackHosts = true
		middleware.authURL = "http://localhost:8080/oauth/authorize"
		middleware.issuerURL = "http://localhost:8080"

		got := middleware.buildAuthURL("http://localhost:5555/callback", "state123", "nonce456", "")

		if got == "" {
			t.Fatal("buildAuthURL returned empty string for a loopback provider with allowLoopbackHosts=true")
		}
		if !strings.HasPrefix(got, "http://localhost:8080/oauth/authorize?") {
			t.Fatalf("buildAuthURL = %q, want prefix %q", got, "http://localhost:8080/oauth/authorize?")
		}
		for _, want := range []string{"client_id=", "state=state123", "nonce=nonce456"} {
			if !strings.Contains(got, want) {
				t.Fatalf("buildAuthURL = %q, want it to contain %q", got, want)
			}
		}
	})

	t.Run("default allowLoopbackHosts=false pins pre-fix empty-string behavior", func(t *testing.T) {
		middleware := createMinimalMiddleware() // allowLoopbackHosts left at zero value (false)
		middleware.authURL = "http://localhost:8080/oauth/authorize"
		middleware.issuerURL = "http://localhost:8080"

		got := middleware.buildAuthURL("http://localhost:5555/callback", "state123", "nonce456", "")

		if got != "" {
			t.Fatalf("buildAuthURL = %q, want empty string when a loopback provider is not opted in", got)
		}
	})
}

// issue154BaseConfig returns a valid Config with providerURL.
func issue154BaseConfig(providerURL string) *Config {
	return &Config{
		ProviderURL:          providerURL,
		ClientID:             "test-client",
		ClientSecret:         "test-secret",
		CallbackURL:          "/callback",
		SessionEncryptionKey: "this-is-a-valid-session-key-32b!",
		RateLimit:            100,
	}
}

// NewWithContext derives allowLoopbackHosts from config.ProviderURL before the discovery goroutine
// starts, so no live endpoint is needed.
func TestIssue154NewWithContextDerivation(t *testing.T) {
	t.Run("loopback providerURL derives allowLoopbackHosts=true", func(t *testing.T) {
		// A real loopback server lets discovery finish, so Close() does not wait out its shutdown
		// timeout.
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(ProviderMetadata{
					Issuer:   srv.URL,
					AuthURL:  srv.URL + "/auth",
					TokenURL: srv.URL + "/token",
					JWKSURL:  srv.URL + "/jwks",
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		cfg := issue154BaseConfig(srv.URL)
		oidc, err := NewWithContext(context.Background(), cfg, nil, "issue154-loopback")
		if err != nil {
			t.Fatalf("NewWithContext must accept a valid loopback config, got: %v", err)
		}
		defer func() { _ = oidc.Close() }()

		if !oidc.allowLoopbackHosts {
			t.Fatal("expected allowLoopbackHosts=true for a loopback providerURL")
		}
	})

	t.Run("non-loopback providerURL derives allowLoopbackHosts=false", func(t *testing.T) {
		cfg := issue154BaseConfig("https://provider.invalid")
		oidc, err := NewWithContext(context.Background(), cfg, nil, "issue154-remote")
		if err != nil {
			t.Fatalf("NewWithContext must accept a valid remote config, got: %v", err)
		}
		defer func() { _ = oidc.Close() }()

		if oidc.allowLoopbackHosts {
			t.Fatal("expected allowLoopbackHosts=false for a non-loopback providerURL")
		}
	})
}

// The discovery sanitizer recomputes isLoopbackProviderURL(t.providerURL), while validateHost
// reads allowLoopbackHosts. Both must agree for a loopback provider.
func TestIssue154DiscoveryAndURLValidationAgree(t *testing.T) {
	oidc := &TraefikOidc{
		providerURL: "http://localhost:8080",
		logger:      NewLogger("debug"),
		clientID:    "test-client",
	}

	metadata := &ProviderMetadata{
		Issuer:   "http://localhost:8080",
		AuthURL:  "http://localhost:8080/oauth/authorize",
		TokenURL: "http://localhost:8080/oauth/token",
		JWKSURL:  "http://localhost:8080/jwks",
	}
	oidc.updateMetadataEndpoints(metadata)

	if oidc.authURL == "" {
		t.Fatal("updateMetadataEndpoints rejected a loopback authURL for a loopback providerURL (discovery layer drift)")
	}

	// URL validation must agree with the derived flag.
	oidc.allowLoopbackHosts = true
	if got := oidc.buildAuthURL("http://localhost:5555/callback", "state", "nonce", ""); got == "" {
		t.Fatal("buildAuthURL returned empty for the discovered loopback authURL with allowLoopbackHosts=true (validation layer drift)")
	}
}
