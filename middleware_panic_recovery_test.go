package traefikoidc

// ServeHTTP's panic recovery must re-panic http.ErrAbortHandler, or a truncated upstream body
// reaches the client as a clean 200. It must also re-panic any panic after t.next was called: next
// gets the unwrapped writer, so tw.wroteHeader cannot show whether a response was committed.
import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// writeHeaderCountingWriter records every WriteHeader and Write. httptest.ResponseRecorder would
// silently drop a second WriteHeader.
type writeHeaderCountingWriter struct {
	header           http.Header
	writeHeaderCalls []int
	bodyWrites       [][]byte
}

func (w *writeHeaderCountingWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *writeHeaderCountingWriter) WriteHeader(code int) {
	w.writeHeaderCalls = append(w.writeHeaderCalls, code)
}

func (w *writeHeaderCountingWriter) Write(b []byte) (int, error) {
	w.bodyWrites = append(w.bodyWrites, append([]byte(nil), b...))
	return len(b), nil
}

// newExcludedPathTraefikOidc drives ServeHTTP down the excluded path straight to next.
func newExcludedPathTraefikOidc(next http.Handler) *TraefikOidc {
	return &TraefikOidc{
		logger:       GetSingletonNoOpLogger(),
		name:         "test",
		excludedURLs: map[string]struct{}{"/public": {}},
		next:         next,
	}
}

// http.ErrAbortHandler is re-panicked and nothing is written.
func TestServeHTTP_PanicWithErrAbortHandler_Repanics(t *testing.T) {
	tObj := newExcludedPathTraefikOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	spy := &writeHeaderCountingWriter{}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/public", nil)

	recovered := func() (r any) {
		defer func() { r = recover() }()
		tObj.ServeHTTP(spy, req)
		return nil
	}()

	if recovered != http.ErrAbortHandler {
		t.Fatalf("ServeHTTP must re-panic http.ErrAbortHandler instead of swallowing it, got %v (type %T)", recovered, recovered)
	}
	if len(spy.writeHeaderCalls) != 0 {
		t.Fatalf("no response must be written before re-panicking ErrAbortHandler, got WriteHeader calls %v", spy.writeHeaderCalls)
	}
}

// A panic after next committed a response adds no second WriteHeader and is re-panicked.
func TestServeHTTP_PanicAfterNextCommitted_NoSuperfluousWriteHeader(t *testing.T) {
	tObj := newExcludedPathTraefikOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		panic("boom after next committed a response")
	}))
	spy := &writeHeaderCountingWriter{}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/public", nil)

	recovered := func() (r any) {
		defer func() { r = recover() }()
		tObj.ServeHTTP(spy, req)
		return nil
	}()

	if recovered != "boom after next committed a response" {
		t.Fatalf("ServeHTTP must re-panic the original value once next has committed a response, got %v (type %T)", recovered, recovered)
	}
	if len(spy.writeHeaderCalls) != 1 || spy.writeHeaderCalls[0] != http.StatusOK {
		t.Fatalf("next's own WriteHeader(200) must be the only WriteHeader call, got %v", spy.writeHeaderCalls)
	}
	if len(spy.bodyWrites) != 1 || string(spy.bodyWrites[0]) != "ok" {
		t.Fatalf("the panic recovery must not touch a response next already committed, got body writes %v", spy.bodyWrites)
	}
}

// A panic before t.next is reached still answers 500.
func TestServeHTTP_PanicBeforeNextCalled_StillAnswers500(t *testing.T) {
	tObj := &TraefikOidc{
		logger: GetSingletonNoOpLogger(),
		name:   "test",
		securityHeadersApplier: func(http.ResponseWriter, *http.Request) {
			panic("boom before next is ever reached")
		},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/protected", nil)

	tObj.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a pre-next panic must still answer 500, got %d", rec.Code)
	}
	if rec.Body.String() != "Internal Server Error" {
		t.Fatalf("a pre-next panic must still answer a body, got %q", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("a panic-induced 500 must not be cached, got Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
}
