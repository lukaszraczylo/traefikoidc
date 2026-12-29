package traefikoidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An https wildcard origin must not admit http: the origin would be reflected with
// AllowCredentials.
func TestIsOriginAllowed_HttpsWildcardRejectsHttpScheme(t *testing.T) {
	allowed := []string{"https://*.example.com"}

	// https apex and subdomains pass.
	if !isOriginAllowed("https://example.com", allowed) {
		t.Errorf("expected https apex to be allowed")
	}
	if !isOriginAllowed("https://api.example.com", allowed) {
		t.Errorf("expected https subdomain to be allowed")
	}
	if !isOriginAllowed("https://a.b.example.com", allowed) {
		t.Errorf("expected nested https subdomain to be allowed")
	}

	// http must be rejected.
	for _, origin := range []string{"http://example.com", "http://api.example.com"} {
		if isOriginAllowed(origin, allowed) {
			t.Errorf("expected %q to be rejected for https wildcard", origin)
		}
	}

	httpAllowed := []string{"http://*.example.com"}
	if !isOriginAllowed("http://api.example.com", httpAllowed) {
		t.Errorf("expected http subdomain to be allowed for http wildcard")
	}
	if isOriginAllowed("https://api.example.com", httpAllowed) {
		t.Errorf("expected https origin to be rejected for http wildcard")
	}
}

func TestIsOriginAllowed_ExactAndCatchAll(t *testing.T) {
	cases := []struct {
		name    string
		origin  string
		allowed []string
		want    bool
	}{
		{"exact match", "https://example.com", []string{"https://example.com"}, true},
		{"catch-all", "https://any.domain.com", []string{"*"}, true},
		{"no match", "https://other.com", []string{"https://example.com"}, false},
		{"empty list", "https://example.com", nil, false},
	}
	for _, tc := range cases {
		if got := isOriginAllowed(tc.origin, tc.allowed); got != tc.want {
			t.Errorf("%s: isOriginAllowed(%q, %v) = %v, want %v", tc.name, tc.origin, tc.allowed, got, tc.want)
		}
	}
}

// No Access-Control-Allow-Origin for a scheme-mismatched origin.
func TestApplySecurityHeaders_CorsWildcardEnsuresScheme(t *testing.T) {
	c := CreateConfig()
	c.SecurityHeaders.CORSEnabled = true
	c.SecurityHeaders.CORSAllowedOrigins = []string{"https://*.example.com"}
	c.SecurityHeaders.CORSAllowCredentials = true

	req := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
	req.Header.Set("Origin", "http://api.example.com")
	rw := httptest.NewRecorder()

	applier := c.GetSecurityHeadersApplier()
	applier(rw, req)

	if got := rw.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("expected no CORS allow-origin for scheme-mismatched origin, got %q", got)
	}
}

// The token exchange uses the redirect_uri persisted at authentication start, never one rebuilt
// from the callback's X-Forwarded-Host.
func TestCallback_UsesPersistedRedirectURL(t *testing.T) {
	const persistedRedirect = "https://app.example/callback"

	testLogger := newNoOpLogger()
	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		0,
		testLogger,
	)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sessionManager.Shutdown()

	var gotRedirect string
	oidc := &TraefikOidc{
		sessionManager: sessionManager,
		logger:         testLogger,
		enablePKCE:     false,
		tokenExchanger: &EnhancedMockTokenExchanger{
			ExchangeCodeFunc: func(ctx context.Context, grantType, code, redirectURL, codeVerifier string) (*TokenResponse, error) {
				gotRedirect = redirectURL
				return &TokenResponse{AccessToken: "access-token", IDToken: "id-token"}, nil
			},
		},
		// Fail after the exchange, to assert redirect_uri.
		tokenVerifier: &EnhancedMockTokenVerifier{Err: errRedirectIntoStub},
	}

	csrf := "csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback", nil)
	rw := httptest.NewRecorder()
	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	session.SetCSRF(csrf)
	session.SetNonce("nonce")
	session.SetRedirectURL(persistedRedirect)
	if err := session.Save(req, rw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	session.returnToPoolSafely()

	// A drifted X-Forwarded-Host that would give a different redirect_uri.
	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrf, nil)
	for _, c := range rw.Result().Cookies() {
		req2.AddCookie(c)
	}
	rw2 := httptest.NewRecorder()
	oidc.handleCallback(rw2, req2, "https://attacker.example/callback")

	if gotRedirect != persistedRedirect {
		t.Fatalf("expected exchange to use persisted redirect_uri %q, got %q", persistedRedirect, gotRedirect)
	}
}

// errRedirectIntoStub is the verifier stub's marker error.
var errRedirectIntoStub = &testRedirectError{}

type testRedirectError struct{}

func (*testRedirectError) Error() string { return "stub verify error" }
