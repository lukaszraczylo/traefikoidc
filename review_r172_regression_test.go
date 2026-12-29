package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The logout redirect and the back-channel 200 carry Cache-Control: no-store.
func TestR172_LogoutResponsesAreNoStore(t *testing.T) {
	t.Run("handleLogout redirect is no-store", func(t *testing.T) {
		oidc := &TraefikOidc{
			logger:                NewLogger("error"),
			sessionManager:        createTestSessionManager(t),
			postLogoutRedirectURI: "",
		}
		req := httptest.NewRequest(http.MethodGet, "/logout", nil)
		rw := httptest.NewRecorder()
		oidc.handleLogout(rw, req)

		if rw.Code != http.StatusFound {
			t.Fatalf("handleLogout should redirect (302), got %d", rw.Code)
		}
		if got := rw.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Fatalf("logout redirect must carry Cache-Control: no-store, got %q", got)
		}
		if loc := rw.Header().Get("Location"); loc == "" {
			t.Fatal("expected a Location header on the logout redirect")
		}
	})

	t.Run("handleBackchannelLogout 200 is no-store", func(t *testing.T) {
		h := newR87LogoutHarness(t)
		claims := r87BaseClaims()
		claims["exp"] = int64(1) << 40 // far-future exp, valid

		req := httptest.NewRequest(http.MethodPost, "/backchannel-logout",
			strings.NewReader("logout_token="+url.QueryEscape(h.tok(claims))))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rw := httptest.NewRecorder()
		h.oidc.handleBackchannelLogout(rw, req)

		if rw.Code != http.StatusOK {
			t.Fatalf("backchannel logout should 200, got %d", rw.Code)
		}
		if got := rw.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Fatalf("backchannel 200 must carry Cache-Control: no-store, got %q", got)
		}
	})
}
