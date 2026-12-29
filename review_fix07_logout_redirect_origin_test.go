package traefikoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// RP-initiated logout with the default postLogoutRedirectURI "/" must send
// post_logout_redirect_uri, rebuilt from the scheme and host of the redirect_url saved at
// authentication start, a trusted origin. "/" is what production sends; "/bye" and "" cover the
// other branches.
func TestHandleLogout_RebuildsPostLogoutRedirectURIFromTrustedOrigin(t *testing.T) {
	tests := []struct {
		name                  string
		postLogoutRedirectURI string
		want                  string
	}{
		{
			name:                  "production default '/'",
			postLogoutRedirectURI: "/",
			want:                  "https://app.example.com/",
		},
		{
			name:                  "relative path",
			postLogoutRedirectURI: "/bye",
			want:                  "https://app.example.com/bye",
		},
		{
			name:                  "zero-value empty string",
			postLogoutRedirectURI: "",
			want:                  "https://app.example.com/",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sm := createTestSessionManager(t)

			base := httptest.NewRequest(http.MethodGet, "/protected", nil)
			baseRec := httptest.NewRecorder()
			session, err := sm.GetSession(base)
			if err != nil {
				t.Fatalf("GetSession: %v", err)
			}
			// SetIDToken validates JWT form, so a signed token is needed to survive the cookie
			// round trip; handleLogout does not verify it.
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			now := time.Now()
			idToken, err := createTestJWT(key, "RS256", "test-key", map[string]interface{}{
				"iss": "https://idp.example.com",
				"aud": "test-client",
				"exp": float64(now.Add(time.Hour).Unix()),
				"iat": float64(now.Unix()),
				"sub": "test-user",
			})
			if err != nil {
				t.Fatalf("createTestJWT: %v", err)
			}
			session.SetIDToken(idToken)
			session.SetRedirectURL("https://app.example.com/oidc/callback")
			if err := session.Save(base, baseRec); err != nil {
				t.Fatalf("Save: %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, "/logout", nil)
			for _, c := range baseRec.Result().Cookies() {
				req.AddCookie(c)
			}
			rw := httptest.NewRecorder()

			oidc := &TraefikOidc{
				logger:                NewLogger("error"),
				sessionManager:        sm,
				postLogoutRedirectURI: tc.postLogoutRedirectURI,
				endSessionURL:         "https://idp.example.com/end-session",
				tokenCache:            NewTokenCache(),
			}
			oidc.handleLogout(rw, req)

			if rw.Code != http.StatusFound {
				t.Fatalf("expected 302 redirect to the IdP end-session endpoint, got %d", rw.Code)
			}
			loc := rw.Header().Get("Location")
			u, err := url.Parse(loc)
			if err != nil {
				t.Fatalf("Location header %q did not parse: %v", loc, err)
			}
			got := u.Query().Get("post_logout_redirect_uri")
			if got != tc.want {
				t.Fatalf("post_logout_redirect_uri = %q, want %q (derived from the persisted redirect_url origin)", got, tc.want)
			}
		})
	}
}
