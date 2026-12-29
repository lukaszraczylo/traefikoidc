package traefikoidc

import (
	"net/http"
	"testing"
	"text/template"
	"time"
)

// newTestOIDC returns a TraefikOidc ready for ServeHTTP tests: a 200 next handler, closed
// initComplete, a real session manager, startup barriers passed and a test issuer and client. opts
// override any field. Prefer it to hand-built literals.
func newTestOIDC(t *testing.T, opts ...func(*TraefikOidc)) *TraefikOidc {
	t.Helper()
	oidc := &TraefikOidc{
		next:                         http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		logger:                       NewLogger("error"),
		initComplete:                 make(chan struct{}),
		sessionManager:               createTestSessionManager(t),
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		redirURLPath:                 "/callback",
		clientID:                     "test-client",
	}
	close(oidc.initComplete)
	for _, opt := range opts {
		opt(oidc)
	}
	return oidc
}

// stubIntrospectionCache returns one canned response, or a miss when v is nil.
type stubIntrospectionCache struct{ v *IntrospectionResponse }

func (s *stubIntrospectionCache) Set(key string, value any, ttl time.Duration) {}
func (s *stubIntrospectionCache) Get(key string) (any, bool) {
	if s.v != nil {
		return s.v, true
	}
	return nil, false
}
func (s *stubIntrospectionCache) Delete(key string)        {}
func (s *stubIntrospectionCache) SetMaxSize(size int)      {}
func (s *stubIntrospectionCache) Size() int                { return 0 }
func (s *stubIntrospectionCache) Clear()                   {}
func (s *stubIntrospectionCache) Cleanup()                 {}
func (s *stubIntrospectionCache) Close()                   {}
func (s *stubIntrospectionCache) GetStats() map[string]any { return nil }

// mustTemplate parses a header template or panics.
func mustTemplate(src string) *template.Template {
	tmpl, err := template.New("h").Parse(src)
	if err != nil {
		panic(err)
	}
	return tmpl
}
