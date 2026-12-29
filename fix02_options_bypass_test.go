package traefikoidc

// shouldBypassAuth must not bypass every OPTIONS request: only a CORS preflight (Origin and
// Access-Control-Request-Method), and only with AllowUnauthenticatedPreflight (default off; see
// fix02b). A non-browser client can forge both headers, so the response body is discarded. Tests
// here set allowUnauthenticatedPreflight: true to exercise the header gate itself.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A bare OPTIONS request is not a preflight and needs auth.
func TestShouldBypassAuth_BareOptionsDoesNotBypass(t *testing.T) {
	tObj := &TraefikOidc{logger: GetSingletonNoOpLogger(), allowUnauthenticatedPreflight: true}
	req := httptest.NewRequest(http.MethodOptions, "/api/resource", nil)

	if bypass, reason := tObj.shouldBypassAuth(req); bypass {
		t.Fatalf("bare OPTIONS (no Origin, no Access-Control-Request-Method) must not bypass auth, got bypass reason %q", reason)
	}
}

// Origin alone does not bypass.
func TestShouldBypassAuth_OptionsWithOnlyOriginDoesNotBypass(t *testing.T) {
	tObj := &TraefikOidc{logger: GetSingletonNoOpLogger(), allowUnauthenticatedPreflight: true}
	req := httptest.NewRequest(http.MethodOptions, "/api/resource", nil)
	req.Header.Set("Origin", "https://app.example.com")

	if bypass, reason := tObj.shouldBypassAuth(req); bypass {
		t.Fatalf("OPTIONS with only Origin set must not bypass auth, got bypass reason %q", reason)
	}
}

// A preflight with both headers bypasses.
func TestShouldBypassAuth_GenuinePreflightBypasses(t *testing.T) {
	tObj := &TraefikOidc{logger: GetSingletonNoOpLogger(), allowUnauthenticatedPreflight: true}
	req := httptest.NewRequest(http.MethodOptions, "/api/resource", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")

	bypass, reason := tObj.shouldBypassAuth(req)
	if !bypass {
		t.Fatal("a genuine CORS preflight (Origin + Access-Control-Request-Method) must bypass auth")
	}
	if reason != bypassReasonOptions {
		t.Fatalf("preflight bypass reason = %q, want %q", reason, bypassReasonOptions)
	}
}

// An unauthenticated bare OPTIONS request must not reach the next handler.
func TestServeHTTP_UnauthenticatedBareOptionsDoesNotReachBackend(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TOP-SECRET-PAYROLL"))
	})

	initComplete := make(chan struct{})
	close(initComplete)

	tObj := &TraefikOidc{
		logger:                        GetSingletonNoOpLogger(),
		name:                          "test",
		next:                          next,
		sessionManager:                sm,
		redirURLPath:                  "/callback",
		authURL:                       "https://idp.example.com/authorize",
		issuerURL:                     "https://idp.example.com",
		clientID:                      "test-client-id",
		scopes:                        []string{"openid"},
		initComplete:                  initComplete,
		allowUnauthenticatedPreflight: true,
	}

	req := httptest.NewRequest(http.MethodOptions, "https://app.example.com/secret.txt", nil)
	rw := httptest.NewRecorder()

	tObj.ServeHTTP(rw, req)

	if nextCalled {
		t.Fatalf("unauthenticated bare OPTIONS must not reach the backend, but next handler ran (status=%d body=%q)", rw.Code, rw.Body.String())
	}
	if rw.Code == http.StatusOK && strings.Contains(rw.Body.String(), "TOP-SECRET-PAYROLL") {
		t.Fatalf("protected content leaked through an unauthenticated OPTIONS request: status=%d body=%q", rw.Code, rw.Body.String())
	}
}

// A real preflight reaches the backend.
func TestServeHTTP_GenuinePreflightReachesBackend(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
		w.WriteHeader(http.StatusNoContent)
	})

	initComplete := make(chan struct{})
	close(initComplete)

	tObj := &TraefikOidc{
		logger:                        GetSingletonNoOpLogger(),
		name:                          "test",
		next:                          next,
		sessionManager:                sm,
		redirURLPath:                  "/callback",
		authURL:                       "https://idp.example.com/authorize",
		issuerURL:                     "https://idp.example.com",
		clientID:                      "test-client-id",
		scopes:                        []string{"openid"},
		initComplete:                  initComplete,
		allowUnauthenticatedPreflight: true,
	}

	req := httptest.NewRequest(http.MethodOptions, "https://app.example.com/secret.txt", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rw := httptest.NewRecorder()

	tObj.ServeHTTP(rw, req)

	if !nextCalled {
		t.Fatalf("a genuine CORS preflight must still reach the backend, got status=%d body=%q", rw.Code, rw.Body.String())
	}
}

// A forged preflight (both headers, no session) is still forwarded, so CORS headers are answered,
// but must not receive the backend's body.
func TestServeHTTP_ForgedPreflightDoesNotLeakBody(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("TOP-SECRET-PAYROLL"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	next := http.FileServer(http.Dir(dir))

	initComplete := make(chan struct{})
	close(initComplete)

	tObj := &TraefikOidc{
		logger:                        GetSingletonNoOpLogger(),
		name:                          "test",
		next:                          next,
		sessionManager:                sm,
		redirURLPath:                  "/callback",
		authURL:                       "https://idp.example.com/authorize",
		issuerURL:                     "https://idp.example.com",
		clientID:                      "test-client-id",
		scopes:                        []string{"openid"},
		initComplete:                  initComplete,
		allowUnauthenticatedPreflight: true,
	}

	req := httptest.NewRequest(http.MethodOptions, "https://app.example.com/secret.txt", nil)
	req.Header.Set("Origin", "https://attacker.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rw := httptest.NewRecorder()

	tObj.ServeHTTP(rw, req)

	if strings.Contains(rw.Body.String(), "TOP-SECRET-PAYROLL") {
		t.Fatalf("forged preflight leaked protected content: status=%d body=%q", rw.Code, rw.Body.String())
	}
}
