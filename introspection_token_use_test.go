package traefikoidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServeHTTP_Bearer_IntrospectionRejectsOtherTokenKinds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, field, value string
		want               int
	}{
		{name: "no marker", want: http.StatusOK},
		{name: "token_use access", field: "token_use", value: "access", want: http.StatusOK},
		{name: "typ Bearer", field: "typ", value: "Bearer", want: http.StatusOK},
		{name: "typ at+jwt", field: "typ", value: "at+jwt", want: http.StatusOK},
		{name: "token_use refresh", field: "token_use", value: "refresh", want: http.StatusUnauthorized},
		{name: "token_use id", field: "token_use", value: "id", want: http.StatusUnauthorized},
		{name: "typ Refresh", field: "typ", value: "Refresh", want: http.StatusUnauthorized},
		{name: "typ Offline", field: "typ", value: "Offline", want: http.StatusUnauthorized},
		{name: "typ ID", field: "typ", value: "ID", want: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				body := map[string]interface{}{
					"active": true, "sub": "user-1", "client_id": "https://api.example.com",
					"aud": "https://api.example.com", "iat": time.Now().Unix(),
				}
				if tc.field != "" {
					body[tc.field] = tc.value
				}
				_ = json.NewEncoder(w).Encode(body)
			}))
			defer idp.Close()
			oidc := makeBearerOIDC(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			oidc.requireTokenIntrospection = true
			oidc.allowOpaqueTokens = true
			oidc.introspectionURL = idp.URL
			oidc.httpClient = idp.Client()

			opaque := "opaque-token-" + tc.value
			jwt := makeBearerJWT(t, defaultBearerHeader(), defaultBearerClaims())
			seedVerified(t, oidc, jwt, defaultBearerClaims())
			for kind, token := range map[string]string{"opaque": opaque, "jwt": jwt} {
				req := httptest.NewRequest(http.MethodGet, "/api/work", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				rw := httptest.NewRecorder()
				oidc.ServeHTTP(rw, req)
				if rw.Code != tc.want {
					t.Errorf("%s: status=%d, want %d", kind, rw.Code, tc.want)
				}
			}
			if err := oidc.validateOpaqueToken(opaque); (err == nil) != (tc.want == http.StatusOK) {
				t.Errorf("session path: err=%v", err)
			}
		})
	}
}
