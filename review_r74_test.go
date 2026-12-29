package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A panic after next was reached is re-panicked unchanged and nothing is written, so net/http or
// Traefik's recovery decides: a swallowed panic reads as a successful, truncated 200. A panic
// before next gets a 500.
func TestServeHTTP_RecoversHandlerPanic(t *testing.T) {
	oidc := &TraefikOidc{
		next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("boom")
		}),
		logger:       NewLogger("error"),
		excludedURLs: map[string]struct{}{"/health": {}},
	}

	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)

	recovered := func() (r any) {
		defer func() { r = recover() }()
		oidc.ServeHTTP(rw, req)
		return nil
	}()

	if recovered != "boom" {
		t.Fatalf("once next has been reached, ServeHTTP must re-panic the original value instead of swallowing it, got %v (type %T)", recovered, recovered)
	}
	if rw.Code != http.StatusOK {
		t.Fatalf("ServeHTTP must not write a response of its own before re-panicking; httptest.Recorder's unwritten default is 200, got %d", rw.Code)
	}
	if rw.Body.Len() != 0 {
		t.Fatalf("ServeHTTP must not write a response of its own before re-panicking, got body %q", rw.Body.String())
	}
}
