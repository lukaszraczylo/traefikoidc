package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// RP logout blacklists the session's tokens, so a captured copy cannot be reused.
func TestLogoutBlacklistsSessionTokens(t *testing.T) {
	require := require.New(t)

	tOidc := newTestOIDC(t, func(o *TraefikOidc) {
		o.endSessionURL = ""          // no end-session endpoint: local redirect
		o.tokenBlacklist = NewCache() // generic cache used as the blacklist
		o.httpClient = &http.Client{}
		o.clientID = "test-client-id"
		o.audience = "test-client-id"
		o.clientSecret = "test-client-secret"
		o.tokenCache = NewTokenCache()
		o.forceHTTPS = false
	})

	req := httptest.NewRequest("GET", "/logout", nil)
	req.Header.Set("Host", "test-host")
	rr := httptest.NewRecorder()

	session, err := tOidc.sessionManager.GetSession(req)
	require.NoError(err)
	session.SetAuthenticated(true)
	session.SetAccessToken(ValidAccessToken)
	session.SetIDToken(ValidIDToken)
	session.SetRefreshToken(ValidRefreshToken)
	require.NoError(session.Save(req, rr))
	for _, cookie := range rr.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rr = httptest.NewRecorder()

	tOidc.handleLogout(rr, req)
	require.Equal(http.StatusFound, rr.Code, "logout should redirect")

	// Every token is blacklisted.
	for _, tok := range []string{ValidAccessToken, ValidIDToken, ValidRefreshToken} {
		if !tOidc.isTokenBlacklisted(tok) {
			t.Errorf("token %q must be blacklisted after logout", tok)
		}
	}
}
