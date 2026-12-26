package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServeHTTP_AllowListsFoldASCIIOnly(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, sub      string
		users, domains []string
		want           int
	}{
		{name: "ascii case in user", sub: "Kim@Company.com", users: []string{"kim@company.com"}, want: http.StatusOK},
		{name: "kelvin sign in user", sub: "\u212Aim@company.com", users: []string{"kim@company.com"}, want: http.StatusForbidden},
		{name: "dotted I in user", sub: "\u0130vy@company.com", users: []string{"ivy@company.com"}, want: http.StatusForbidden},
		{name: "kelvin sign in entry", sub: "kim@company.com", users: []string{"\u212Aim@company.com"}, want: http.StatusForbidden},
		{name: "exact non-ascii entry", sub: "\u00c9va@company.com", users: []string{"\u00c9va@company.com"}, want: http.StatusOK},
		{name: "ascii case in domain", sub: "a@INC.com", domains: []string{"inc.com"}, want: http.StatusOK},
		{name: "dotted I in domain", sub: "a@\u0130nc.com", domains: []string{"inc.com"}, want: http.StatusForbidden},
		{name: "kelvin sign in domain", sub: "a@\u212Aorp.com", domains: []string{"korp.com"}, want: http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			oidc.userIdentifierClaim = "email"
			oidc.allowedUsers = createCaseInsensitiveStringMap(tc.users)
			oidc.allowedUserDomains = createCaseInsensitiveStringMap(tc.domains)
			claims := defaultBearerClaims()
			claims["sub"] = tc.sub
			token := makeBearerJWT(t, defaultBearerHeader(), claims)
			seedVerified(t, oidc, token, claims)

			req := httptest.NewRequest(http.MethodGet, "/api/work", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rw := httptest.NewRecorder()
			oidc.ServeHTTP(rw, req)

			if rw.Code != tc.want {
				t.Fatalf("status=%d, want %d", rw.Code, tc.want)
			}
		})
	}
}
