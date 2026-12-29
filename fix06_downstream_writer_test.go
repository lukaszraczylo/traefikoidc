package traefikoidc

// t.next.ServeHTTP must get the original writer, not *trackingWriter: under yaegi the interop
// wrapper adds no Flusher or Unwrap, so Flush from Traefik's compiled ReverseProxy fails in
// production although native tests pass (see checkSSEFlushReachesNext in cmd/yaegicheck).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// nextWriterSpy records whether the writer handed to next is, or wraps, a *trackingWriter.
func nextWriterSpy(called *bool, sawTrackingWriter *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*called = true
		if _, ok := w.(*trackingWriter); ok {
			*sawTrackingWriter = true
		}
		w.WriteHeader(http.StatusOK)
	})
}

// authenticatedRequestWithCookie returns a request with a saved authenticated session, which the
// SSE/WebSocket bypass cookie check admits.
func authenticatedRequestWithCookie(t *testing.T, sm *SessionManager, user string) *http.Request {
	t.Helper()
	setupReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/stream", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	session.SetAuthenticated(true)
	session.SetUserIdentifier(user)
	session.SetIDToken(tokenWithGroups(t, map[string]interface{}{"sub": "user"}))
	rr := httptest.NewRecorder()
	if err := session.Save(setupReq, rr); err != nil {
		t.Fatalf("Save: %v", err)
	}
	session.returnToPoolSafely()

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/stream", nil)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

// SSE bypass gives next the unwrapped writer; the WebSocket test below does the same.
func TestServeHTTP_SSEBypass_NextReceivesUnwrappedWriter(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	var called, sawTrackingWriter bool
	initComplete := make(chan struct{})
	close(initComplete)
	tObj := trustSessionTokens(&TraefikOidc{
		logger:         GetSingletonNoOpLogger(),
		name:           "test",
		next:           nextWriterSpy(&called, &sawTrackingWriter),
		sessionManager: sm,
		initComplete:   initComplete,
	})

	req := authenticatedRequestWithCookie(t, sm, "user@example.com")
	req.Header.Set("Accept", "text/event-stream")
	rw := httptest.NewRecorder()

	tObj.ServeHTTP(rw, req)

	if !called {
		t.Fatalf("next handler was not invoked (status=%d body=%q); the authenticated SSE bypass must forward", rw.Code, rw.Body.String())
	}
	if sawTrackingWriter {
		t.Fatal("next handler received the interpreted trackingWriter on the SSE bypass path, not the original ResponseWriter")
	}
}

func TestServeHTTP_WebSocketBypass_NextReceivesUnwrappedWriter(t *testing.T) {
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	var called, sawTrackingWriter bool
	initComplete := make(chan struct{})
	close(initComplete)
	tObj := trustSessionTokens(&TraefikOidc{
		logger:         GetSingletonNoOpLogger(),
		name:           "test",
		next:           nextWriterSpy(&called, &sawTrackingWriter),
		sessionManager: sm,
		initComplete:   initComplete,
	})

	req := authenticatedRequestWithCookie(t, sm, "user@example.com")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rw := httptest.NewRecorder()

	tObj.ServeHTTP(rw, req)

	if !called {
		t.Fatalf("next handler was not invoked (status=%d body=%q); the authenticated WebSocket bypass must forward", rw.Code, rw.Body.String())
	}
	if sawTrackingWriter {
		t.Fatal("next handler received the interpreted trackingWriter on the WebSocket bypass path, not the original ResponseWriter")
	}
}

// The authenticated path (forwardAuthorized, shared with bearer auth) unwraps the *trackingWriter
// that ServeHTTP passes in.
func TestForwardAuthorized_NextReceivesUnwrappedWriter(t *testing.T) {
	var called, sawTrackingWriter bool
	oidc := &TraefikOidc{
		logger: GetSingletonNoOpLogger(),
		next:   nextWriterSpy(&called, &sawTrackingWriter),
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	tw := &trackingWriter{ResponseWriter: rec}
	p := &principal{Identifier: "user@example.com"}

	oidc.forwardAuthorized(tw, req, p)

	if !called {
		t.Fatal("next handler was not invoked")
	}
	if sawTrackingWriter {
		t.Fatal("next handler received the interpreted trackingWriter on the authenticated path, not the original ResponseWriter")
	}
}
