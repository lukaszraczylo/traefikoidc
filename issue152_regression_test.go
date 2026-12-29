package traefikoidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// RevocationURL, OIDCEndSessionURL and IntrospectionURL are operator overrides: non-empty values
// win over discovery on every metadata refresh and seed the live fields if discovery fails. They
// skip validateDiscoveredEndpoint and the introspection same-host pin, because they are trusted
// like providerURL (issue #152).

// issue152BaseConfig returns a valid Config.
func issue152BaseConfig() *Config {
	return &Config{
		ProviderURL:          "https://provider.example.com",
		ClientID:             "test-client",
		ClientSecret:         "test-secret",
		CallbackURL:          "/callback",
		SessionEncryptionKey: "this-is-a-valid-session-key-32b!",
		RateLimit:            100,
	}
}

// issue152Endpoints reads the three live endpoint fields under metadataMu.
func issue152Endpoints(oidc *TraefikOidc) (revocation, endSession, introspection string) {
	oidc.metadataMu.RLock()
	defer oidc.metadataMu.RUnlock()
	return oidc.revocationURL, oidc.endSessionURL, oidc.introspectionURL
}

// Without overrides, discovered values are used.
func TestIssue152DefaultPreservation(t *testing.T) {
	t.Run("discovered values populate live fields and snapshot", func(t *testing.T) {
		oidc := &TraefikOidc{
			providerURL: "https://provider.example.com",
			logger:      NewLogger("error"),
			clientID:    "test-client",
		}
		metadata := &ProviderMetadata{
			Issuer:           "https://provider.example.com",
			AuthURL:          "https://provider.example.com/authorize",
			TokenURL:         "https://provider.example.com/token",
			JWKSURL:          "https://provider.example.com/jwks",
			RevokeURL:        "https://provider.example.com/revoke",
			EndSessionURL:    "https://provider.example.com/endsession",
			IntrospectionURL: "https://provider.example.com/introspect",
			RegistrationURL:  "https://provider.example.com/register",
		}

		oidc.updateMetadataEndpoints(metadata)

		revocation, endSession, introspection := issue152Endpoints(oidc)
		if revocation != metadata.RevokeURL {
			t.Fatalf("revocationURL = %q, want discovered %q", revocation, metadata.RevokeURL)
		}
		if endSession != metadata.EndSessionURL {
			t.Fatalf("endSessionURL = %q, want discovered %q", endSession, metadata.EndSessionURL)
		}
		if introspection != metadata.IntrospectionURL {
			t.Fatalf("introspectionURL = %q, want discovered %q", introspection, metadata.IntrospectionURL)
		}

		snap := oidc.metadataSnap()
		if snap == nil {
			t.Fatal("metadataSnap() returned nil after updateMetadataEndpoints")
		}
		if snap.RevocationURL != metadata.RevokeURL || snap.EndSessionURL != metadata.EndSessionURL || snap.IntrospectionURL != metadata.IntrospectionURL {
			t.Fatalf("metadataSnapshot = %+v, want it to match discovered metadata %+v", snap, metadata)
		}
	})

	t.Run("discovery omits introspection and no override leaves it empty", func(t *testing.T) {
		oidc := &TraefikOidc{
			providerURL: "https://provider.example.com",
			logger:      NewLogger("error"),
			clientID:    "test-client",
		}
		metadata := &ProviderMetadata{
			Issuer:   "https://provider.example.com",
			AuthURL:  "https://provider.example.com/authorize",
			TokenURL: "https://provider.example.com/token",
			JWKSURL:  "https://provider.example.com/jwks",
			// IntrospectionURL intentionally omitted.
		}

		oidc.updateMetadataEndpoints(metadata)

		_, _, introspection := issue152Endpoints(oidc)
		if introspection != "" {
			t.Fatalf("introspectionURL = %q, want empty when discovery omits it and no override is set", introspection)
		}
	})
}

// Overrides win whether discovery omits (a) or supplies (b) the endpoint, and a cross-host
// introspection override survives the same-host pin (c).
func TestIssue152OverridesWin(t *testing.T) {
	overrideRevocation := "https://override.example.com/revoke"
	overrideEndSession := "https://override.example.com/endsession"
	overrideIntrospection := "https://override.example.com/introspect"

	newOverriddenOidc := func() *TraefikOidc {
		return &TraefikOidc{
			providerURL:            "https://provider.example.com",
			logger:                 NewLogger("error"),
			clientID:               "test-client",
			configRevocationURL:    overrideRevocation,
			configEndSessionURL:    overrideEndSession,
			configIntrospectionURL: overrideIntrospection,
		}
	}

	t.Run("discovery omits endpoints, overrides fill them in", func(t *testing.T) {
		oidc := newOverriddenOidc()
		metadata := &ProviderMetadata{
			Issuer:   "https://provider.example.com",
			AuthURL:  "https://provider.example.com/authorize",
			TokenURL: "https://provider.example.com/token",
			JWKSURL:  "https://provider.example.com/jwks",
		}

		oidc.updateMetadataEndpoints(metadata)

		revocation, endSession, introspection := issue152Endpoints(oidc)
		if revocation != overrideRevocation || endSession != overrideEndSession || introspection != overrideIntrospection {
			t.Fatalf("got (%q, %q, %q), want overrides (%q, %q, %q)",
				revocation, endSession, introspection, overrideRevocation, overrideEndSession, overrideIntrospection)
		}
		snap := oidc.metadataSnap()
		if snap == nil || snap.RevocationURL != overrideRevocation || snap.EndSessionURL != overrideEndSession || snap.IntrospectionURL != overrideIntrospection {
			t.Fatalf("metadataSnapshot = %+v, want overrides", snap)
		}
	})

	t.Run("discovery supplies different values, overrides win anyway", func(t *testing.T) {
		oidc := newOverriddenOidc()
		metadata := &ProviderMetadata{
			Issuer:           "https://provider.example.com",
			AuthURL:          "https://provider.example.com/authorize",
			TokenURL:         "https://provider.example.com/token",
			JWKSURL:          "https://provider.example.com/jwks",
			RevokeURL:        "https://provider.example.com/discovered-revoke",
			EndSessionURL:    "https://provider.example.com/discovered-endsession",
			IntrospectionURL: "https://provider.example.com/discovered-introspect",
		}

		oidc.updateMetadataEndpoints(metadata)

		revocation, endSession, introspection := issue152Endpoints(oidc)
		if revocation != overrideRevocation || endSession != overrideEndSession || introspection != overrideIntrospection {
			t.Fatalf("got (%q, %q, %q), want overrides (%q, %q, %q) to beat discovered values",
				revocation, endSession, introspection, overrideRevocation, overrideEndSession, overrideIntrospection)
		}
	})

	t.Run("cross-host introspection: discovered is zeroed, override survives", func(t *testing.T) {
		// Without an override a cross-host discovered introspection endpoint is dropped.
		oidc := &TraefikOidc{
			providerURL: "https://provider.example.com",
			logger:      NewLogger("error"),
			clientID:    "test-client",
		}
		metadata := &ProviderMetadata{
			Issuer:           "https://provider.example.com",
			AuthURL:          "https://provider.example.com/authorize",
			TokenURL:         "https://provider.example.com/token",
			JWKSURL:          "https://provider.example.com/jwks",
			IntrospectionURL: "https://attacker.example.com/introspect",
		}
		oidc.updateMetadataEndpoints(metadata)
		if _, _, introspection := issue152Endpoints(oidc); introspection != "" {
			t.Fatalf("introspectionURL = %q, want empty: discovered cross-host introspection must be zeroed by the same-host pin", introspection)
		}

		// The same value as an override survives.
		oidcWithOverride := &TraefikOidc{
			providerURL:            "https://provider.example.com",
			logger:                 NewLogger("error"),
			clientID:               "test-client",
			configIntrospectionURL: overrideIntrospection,
		}
		oidcWithOverride.updateMetadataEndpoints(metadata)
		if _, _, introspection := issue152Endpoints(oidcWithOverride); introspection != overrideIntrospection {
			t.Fatalf("introspectionURL = %q, want override %q to survive despite being cross-host", introspection, overrideIntrospection)
		}
	})
}

// Overrides are re-applied on every metadata refresh.
func TestIssue152RefreshSurvival(t *testing.T) {
	overrideRevocation := "https://override.example.com/revoke"
	overrideEndSession := "https://override.example.com/endsession"
	overrideIntrospection := "https://override.example.com/introspect"

	oidc := &TraefikOidc{
		providerURL:            "https://provider.example.com",
		logger:                 NewLogger("error"),
		clientID:               "test-client",
		configRevocationURL:    overrideRevocation,
		configEndSessionURL:    overrideEndSession,
		configIntrospectionURL: overrideIntrospection,
	}

	firstRefresh := &ProviderMetadata{
		Issuer:           "https://provider.example.com",
		AuthURL:          "https://provider.example.com/authorize",
		TokenURL:         "https://provider.example.com/token",
		JWKSURL:          "https://provider.example.com/jwks",
		RevokeURL:        "https://provider.example.com/refresh1-revoke",
		EndSessionURL:    "https://provider.example.com/refresh1-endsession",
		IntrospectionURL: "https://provider.example.com/refresh1-introspect",
	}
	oidc.updateMetadataEndpoints(firstRefresh)
	if revocation, endSession, introspection := issue152Endpoints(oidc); revocation != overrideRevocation || endSession != overrideEndSession || introspection != overrideIntrospection {
		t.Fatalf("after 1st refresh: got (%q, %q, %q), want overrides to hold", revocation, endSession, introspection)
	}

	secondRefresh := &ProviderMetadata{
		Issuer:           "https://provider.example.com",
		AuthURL:          "https://provider.example.com/authorize",
		TokenURL:         "https://provider.example.com/token",
		JWKSURL:          "https://provider.example.com/jwks",
		RevokeURL:        "https://provider.example.com/refresh2-revoke",
		EndSessionURL:    "https://provider.example.com/refresh2-endsession",
		IntrospectionURL: "https://provider.example.com/refresh2-introspect",
	}
	oidc.updateMetadataEndpoints(secondRefresh)
	if revocation, endSession, introspection := issue152Endpoints(oidc); revocation != overrideRevocation || endSession != overrideEndSession || introspection != overrideIntrospection {
		t.Fatalf("after 2nd refresh: got (%q, %q, %q), want overrides to still hold", revocation, endSession, introspection)
	}
}

// NewWithContext populates the config* fields and seeds the live ones, both when discovery
// succeeds and when it fails.
func TestIssue152NewWithContextWiring(t *testing.T) {
	overrideRevocation := "https://override.example.com/revoke"
	overrideEndSession := "https://override.example.com/endsession"
	overrideIntrospection := "https://override.example.com/introspect"

	t.Run("discovery succeeds with different values, overrides still win", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(ProviderMetadata{
					Issuer:           srv.URL,
					AuthURL:          srv.URL + "/auth",
					TokenURL:         srv.URL + "/token",
					JWKSURL:          srv.URL + "/jwks",
					RevokeURL:        srv.URL + "/discovered-revoke",
					EndSessionURL:    srv.URL + "/discovered-endsession",
					IntrospectionURL: srv.URL + "/discovered-introspect",
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		cfg := issue152BaseConfig()
		cfg.ProviderURL = srv.URL
		cfg.RevocationURL = overrideRevocation
		cfg.OIDCEndSessionURL = overrideEndSession
		cfg.IntrospectionURL = overrideIntrospection

		oidc, err := NewWithContext(context.Background(), cfg, nil, "issue152-wiring-success")
		if err != nil {
			t.Fatalf("NewWithContext must accept a valid config with overrides, got: %v", err)
		}
		defer func() { _ = oidc.Close() }()

		<-oidc.initComplete // wait for the discovery goroutine so field reads below are race-safe.

		revocation, endSession, introspection := issue152Endpoints(oidc)
		if revocation != overrideRevocation || endSession != overrideEndSession || introspection != overrideIntrospection {
			t.Fatalf("got (%q, %q, %q), want overrides (%q, %q, %q) to win over successful discovery",
				revocation, endSession, introspection, overrideRevocation, overrideEndSession, overrideIntrospection)
		}
	})

	t.Run("discovery fails outright, cold-start seed holds", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// A status startup discovery does not retry (404, 429 and 5xx are retried), so
			// discovery fails at once.
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		cfg := issue152BaseConfig()
		cfg.ProviderURL = srv.URL
		cfg.RevocationURL = overrideRevocation
		cfg.OIDCEndSessionURL = overrideEndSession
		cfg.IntrospectionURL = overrideIntrospection

		oidc, err := NewWithContext(context.Background(), cfg, nil, "issue152-wiring-coldstart")
		if err != nil {
			t.Fatalf("NewWithContext must accept a valid config even though discovery will fail, got: %v", err)
		}
		defer func() { _ = oidc.Close() }()

		<-oidc.initComplete // discovery has failed and returned by now.

		revocation, endSession, introspection := issue152Endpoints(oidc)
		if revocation != overrideRevocation || endSession != overrideEndSession || introspection != overrideIntrospection {
			t.Fatalf("got (%q, %q, %q), want the constructor's cold-start seed (%q, %q, %q) to survive a failed discovery",
				revocation, endSession, introspection, overrideRevocation, overrideEndSession, overrideIntrospection)
		}
	})
}

// introspectToken reaches the override when discovery omits introspection_endpoint.
func TestIssue152EndToEndIntrospection(t *testing.T) {
	var hits int32
	var gotToken string
	introspectionSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if err := r.ParseForm(); err == nil {
			gotToken = r.PostFormValue("token")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"active": true})
	}))
	defer introspectionSrv.Close()

	oidc := &TraefikOidc{
		providerURL:            "https://provider.example.com",
		logger:                 NewLogger("error"),
		clientID:               "test-client",
		clientSecret:           "test-secret",
		httpClient:             http.DefaultClient,
		configIntrospectionURL: introspectionSrv.URL,
	}
	metadata := &ProviderMetadata{
		Issuer:   "https://provider.example.com",
		AuthURL:  "https://provider.example.com/authorize",
		TokenURL: "https://provider.example.com/token",
		JWKSURL:  "https://provider.example.com/jwks",
		// IntrospectionURL intentionally omitted: the override is the only
		// source of the endpoint.
	}
	oidc.updateMetadataEndpoints(metadata)

	if _, _, introspection := issue152Endpoints(oidc); introspection != introspectionSrv.URL {
		t.Fatalf("introspectionURL = %q, want override %q wired before calling introspectToken", introspection, introspectionSrv.URL)
	}

	resp, err := oidc.introspectToken("opaque-test-token")
	if err != nil {
		t.Fatalf("introspectToken must succeed against the manual override endpoint, got: %v", err)
	}
	if !resp.Active {
		t.Fatal("introspectToken response Active = false, want true")
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("introspection endpoint hit count = %d, want 1", got)
	}
	if gotToken != "opaque-test-token" {
		t.Fatalf("introspection request token = %q, want %q", gotToken, "opaque-test-token")
	}
}

// RevokeTokenWithProvider posts to the configRevocationURL override, and BuildLogoutURL builds
// from the configEndSessionURL override.
func TestIssue152SiblingRevocationAndLogout(t *testing.T) {
	t.Run("RevokeTokenWithProvider posts to the override", func(t *testing.T) {
		var hits int32
		var gotToken string
		revocationSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
			if err := r.ParseForm(); err == nil {
				gotToken = r.PostFormValue("token")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer revocationSrv.Close()

		oidc := &TraefikOidc{
			providerURL:         "https://provider.example.com",
			logger:              NewLogger("error"),
			clientID:            "test-client",
			clientSecret:        "test-secret",
			httpClient:          http.DefaultClient,
			configRevocationURL: revocationSrv.URL,
		}
		metadata := &ProviderMetadata{
			Issuer:   "https://provider.example.com",
			AuthURL:  "https://provider.example.com/authorize",
			TokenURL: "https://provider.example.com/token",
			JWKSURL:  "https://provider.example.com/jwks",
			// RevokeURL intentionally omitted.
		}
		oidc.updateMetadataEndpoints(metadata)

		if err := oidc.RevokeTokenWithProvider("opaque-test-token", "access_token"); err != nil {
			t.Fatalf("RevokeTokenWithProvider must succeed against the manual override endpoint, got: %v", err)
		}
		if got := atomic.LoadInt32(&hits); got != 1 {
			t.Fatalf("revocation endpoint hit count = %d, want 1", got)
		}
		if gotToken != "opaque-test-token" {
			t.Fatalf("revocation request token = %q, want %q", gotToken, "opaque-test-token")
		}
	})

	t.Run("logout URL builder emits the override", func(t *testing.T) {
		overrideEndSession := "https://override.example.com/endsession"
		oidc := &TraefikOidc{
			providerURL:         "https://provider.example.com",
			logger:              NewLogger("error"),
			clientID:            "test-client",
			configEndSessionURL: overrideEndSession,
		}
		metadata := &ProviderMetadata{
			Issuer:   "https://provider.example.com",
			AuthURL:  "https://provider.example.com/authorize",
			TokenURL: "https://provider.example.com/token",
			JWKSURL:  "https://provider.example.com/jwks",
			// EndSessionURL intentionally omitted.
		}
		oidc.updateMetadataEndpoints(metadata)

		_, endSession, _ := issue152Endpoints(oidc)
		if endSession != overrideEndSession {
			t.Fatalf("endSessionURL = %q, want override %q wired before building the logout URL", endSession, overrideEndSession)
		}

		logoutURL, err := BuildLogoutURL(endSession, "idtok123", "https://myapp.example.com/")
		if err != nil {
			t.Fatalf("BuildLogoutURL must succeed with the wired override, got: %v", err)
		}
		if !strings.HasPrefix(logoutURL, overrideEndSession+"?") {
			t.Fatalf("logoutURL = %q, want prefix %q", logoutURL, overrideEndSession+"?")
		}
		if !strings.Contains(logoutURL, "id_token_hint=idtok123") {
			t.Fatalf("logoutURL = %q, want it to contain the id_token_hint", logoutURL)
		}
	})
}

// IntrospectionURL: empty or https is valid, http only for loopback; anything else is rejected.
func TestIssue152ConfigValidation(t *testing.T) {
	cases := []struct {
		name        string
		value       string
		wantErr     bool
		errContains string
	}{
		{"valid HTTPS URL", "https://idp.example.com/introspect", false, ""},
		{"empty is valid (opt-in feature)", "", false, ""},
		{"plaintext HTTP allowed for loopback", "http://localhost:8080/introspect", false, ""},
		{"plaintext HTTP rejected for remote host", "http://evil.example.com/x", true, "introspectionURL must be a valid HTTPS URL"},
		{"malformed URL rejected", "://garbage", true, "introspectionURL must be a valid HTTPS URL"},
		{"URL with no host rejected", "https:///nohost", true, "introspectionURL must be a valid HTTPS URL"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := issue152BaseConfig()
			cfg.IntrospectionURL = tc.value

			err := cfg.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate() with IntrospectionURL=%q must fail", tc.value)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("Validate() error = %q, want substring %q", err.Error(), tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() with IntrospectionURL=%q must succeed, got: %v", tc.value, err)
			}
		})
	}
}

// An invalid IntrospectionURL makes New() fail with "invalid configuration" and an untyped nil
// handler.
func TestIssue152InvalidIntrospectionURLNewContract(t *testing.T) {
	cfg := issue152BaseConfig()
	cfg.IntrospectionURL = "http://evil.example.com/x" // plaintext HTTP to a remote host: rejected.

	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h, err := New(context.Background(), next, cfg, "issue152-invalid-introspection")
	if err == nil {
		t.Fatal("New() must reject an invalid IntrospectionURL")
	}
	if !strings.Contains(err.Error(), "invalid configuration") {
		t.Fatalf("New() error = %q, want it to contain %q", err.Error(), "invalid configuration")
	}
	if h != nil {
		t.Fatalf("New() must return an untyped nil handler on error, got %T", h)
	}
}
