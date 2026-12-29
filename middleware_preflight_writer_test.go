package traefikoidc

// optionsPreflightWriter must strip Content-Length on Write too: with net/http's implicit 200,
// WriteHeader is never called and the discarded body would leave a truncated response.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Write alone strips Content-Length.
func TestOptionsPreflightWriter_WriteWithoutExplicitWriteHeaderDropsContentLength(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &optionsPreflightWriter{ResponseWriter: rec}

	// Content-Length set, then Write without WriteHeader.
	w.Header().Set("Content-Length", "5")
	n, err := w.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write returned an error: %v", err)
	}
	if n != len("hello") {
		t.Fatalf("Write must report the full length was accepted (so callers don't retry/error), got %d", n)
	}

	if cl := rec.Header().Get("Content-Length"); cl != "" {
		t.Fatalf("Content-Length must be stripped even when next never calls WriteHeader explicitly, got %q", cl)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("the body must still be discarded, got %q", rec.Body.String())
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("an implicit-200 write must still commit a 200 status, got %d", rec.Code)
	}
}

// An explicit WriteHeader also strips it.
func TestOptionsPreflightWriter_ExplicitWriteHeaderStillWorks(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &optionsPreflightWriter{ResponseWriter: rec}

	w.Header().Set("Content-Length", "5")
	w.WriteHeader(http.StatusNoContent)
	_, _ = w.Write([]byte("hello"))

	if cl := rec.Header().Get("Content-Length"); cl != "" {
		t.Fatalf("Content-Length must be stripped, got %q", cl)
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("the explicit status must be preserved, got %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("the body must be discarded, got %q", rec.Body.String())
	}
}
