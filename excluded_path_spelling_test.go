package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Spellings that some upstream resolves to another resource must not skip
// authentication, and harmless neighbors must still skip it.
func TestExcludedPathSpellings(t *testing.T) {
	var reached bool
	plugin := newExcludedPathPlugin(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

	cases := []struct {
		name, target string
		want         bool
	}{
		{"extension", "/public.json", true},
		{"two extensions", "/public.min.js", true},
		{"non-ASCII name", "/public/caf%C3%A9", true},
		{"space in name", "/public/a%20.b", true},
		{"dot space name", "/public/.%20env", true},
		{"dot segment with space", "/public/..%20/admin", false},
		{"dot segment with leading space", "/public/%20../admin", false},
		{"dot space dot", "/public/.%20./admin", false},
		{"dot segment with no-break space", "/public/..%C2%A0/admin", false},
		{"three dots", "/public/.../admin", false},
		{"dot segment with space and param", "/public/..%20;a/admin", false},
		{"dot segment with NUL", "/public/..%00/admin", false},
		{"dot segment with tab", "/public/..%09/admin", false},
		{"control byte in name", "/public/a%01b", false},
		{"DEL", "/public/a%7Fb", false},
		{"fullwidth dots", "/public/%EF%BC%8E%EF%BC%8E/admin", false},
		{"two dot leader", "/public/%E2%80%A5/admin", false},
		{"fullwidth solidus", "/public/..%EF%BC%8Fadmin", false},
		{"overlong dot", "/public/%C0%AE%C0%AE/admin", false},
		{"invalid UTF-8", "/public/%FF", false},
		{"extension with sub-path", "/public.x/admin", false},
		{"extension with trailing slash", "/public.x/", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reached = false
			rec := httptest.NewRecorder()
			plugin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.test"+c.target, nil))
			if reached != c.want {
				t.Errorf("%s: skipped auth=%v (status %d), want %v", c.target, reached, rec.Code, c.want)
			}
		})
	}
}
