package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServeHTTP_Bearer_DomainRuleTrustsOnlySub(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, claim, value string
		users              map[string]struct{}
		want               int
	}{
		{name: "editable claim with allowed domain", claim: "preferred_username", value: "attacker@company.com", want: http.StatusForbidden},
		{name: "editable claim listed in allowedUsers", claim: "preferred_username", value: "svc@company.com", users: map[string]struct{}{"svc@company.com": {}}, want: http.StatusOK},
		{name: "sub with allowed domain", claim: "sub", value: "svc@company.com", want: http.StatusOK},
		{name: "sub with other domain", claim: "sub", value: "svc@other.com", want: http.StatusForbidden},
		{name: "sub without address", claim: "sub", value: "service-account-1", want: http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			oidc.userIdentifierClaim = "email"
			oidc.bearerIdentifierClaim = tc.claim
			oidc.allowedUserDomains = map[string]struct{}{"company.com": {}}
			oidc.allowedUsers = tc.users
			claims := defaultBearerClaims()
			claims[tc.claim] = tc.value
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
