package traefikoidc

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newFix33LogoutSession returns a request with access and refresh tokens for handleLogout.
func newFix33LogoutSession(t *testing.T, sm *SessionManager) *http.Request {
	t.Helper()
	base := httptest.NewRequest(http.MethodGet, "/protected", nil)
	baseRec := httptest.NewRecorder()
	session, err := sm.GetSession(base)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	// Tokens must pass the chunk manager's length and content checks.
	session.SetAccessToken("test-access-token-0123456789abcdefghijklmnopqrstuvwxyz")
	session.SetRefreshToken("test-refresh-token-0123456789abcdefghijklmnopqrstuvwxyz")
	if err := session.Save(base, baseRec); err != nil {
		t.Fatalf("Save: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	for _, c := range baseRec.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

// A failed provider revocation must be logged. A refused connection is used because that error is
// only returned, not logged, by RevokeTokenWithProvider.
func TestHandleLogout_LogsProviderRevocationFailure(t *testing.T) {
	// A closed server's URL refuses connections deterministically.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadRevocationURL := srv.URL
	srv.Close()

	sm := createTestSessionManager(t)
	req := newFix33LogoutSession(t, sm)
	rw := httptest.NewRecorder()

	logger := NewLogger("error")
	var logBuf bytes.Buffer
	logger.logError.SetOutput(&logBuf)

	oidc := &TraefikOidc{
		logger:         logger,
		sessionManager: sm,
		tokenCache:     NewTokenCache(),
		httpClient:     http.DefaultClient,
		revocationURL:  deadRevocationURL,
	}
	oidc.handleLogout(rw, req)

	if rw.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect even though revocation failed, got %d", rw.Code)
	}
	logOutput := logBuf.String()
	if !strings.Contains(strings.ToLower(logOutput), "revocation") {
		t.Fatalf("expected an error-level log line naming the failed provider revocation, got: %q", logOutput)
	}
}

// Without a revocation endpoint logout logs nothing.
func TestHandleLogout_NoRevocationLogWhenEndpointNotConfigured(t *testing.T) {
	sm := createTestSessionManager(t)
	req := newFix33LogoutSession(t, sm)
	rw := httptest.NewRecorder()

	logger := NewLogger("error")
	var logBuf bytes.Buffer
	logger.logError.SetOutput(&logBuf)

	oidc := &TraefikOidc{
		logger:         logger,
		sessionManager: sm,
		tokenCache:     NewTokenCache(),
		httpClient:     http.DefaultClient,
		// revocationURL unset returns ErrRevocationEndpointNotConfigured, which is not logged.
	}
	oidc.handleLogout(rw, req)

	if rw.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", rw.Code)
	}
	if logOutput := logBuf.String(); strings.Contains(strings.ToLower(logOutput), "revocation") {
		t.Fatalf("logout must not log an error for the expected 'endpoint not configured' case, got: %q", logOutput)
	}
}

// Each revocation call has a short timeout, so a hung endpoint cannot hang logout.
func TestHandleLogout_RevocationCallIsBounded(t *testing.T) {
	blockUntilClosed := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-blockUntilClosed // never responds within the test's patience
	}))
	defer func() {
		close(blockUntilClosed)
		srv.Close()
	}()

	sm := createTestSessionManager(t)
	req := newFix33LogoutSession(t, sm)
	rw := httptest.NewRecorder()

	oidc := &TraefikOidc{
		logger:         NewLogger("error"),
		sessionManager: sm,
		tokenCache:     NewTokenCache(),
		httpClient:     srv.Client(),
		revocationURL:  srv.URL,
	}

	done := make(chan struct{})
	go func() {
		oidc.handleLogout(rw, req)
		close(done)
	}()

	// Generous for a short timeout, but bounded.
	select {
	case <-done:
		if rw.Code != http.StatusFound {
			t.Fatalf("expected 302 redirect, got %d", rw.Code)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("handleLogout did not return within a bounded time; RevokeTokenWithProvider is not timeout-bounded")
	}
}
