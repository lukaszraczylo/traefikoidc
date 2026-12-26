package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"text/template"
)

func TestServeHTTP_HeaderTemplates_DelimiterInClaimAddsNoListEntry(t *testing.T) {
	t.Parallel()
	join := `{{range $i, $e := .Claims.groups}}{{if $i}},{{end}}{{$e}}{{end}}`
	cases := []struct {
		name, tmpl string
		claims     map[string]interface{}
		want       string
	}{
		{name: "comma in element", tmpl: join, claims: map[string]interface{}{"groups": []interface{}{"dev", "x,admin", "ops"}}, want: "dev,ops"},
		{name: "semicolon and pipe", tmpl: join, claims: map[string]interface{}{"groups": []interface{}{"x;admin", "y|admin", "dev"}}, want: "dev"},
		{name: "nested list", tmpl: `{{range .Claims.realm_access.roles}}{{.}},{{end}}`, claims: map[string]interface{}{"realm_access": map[string]interface{}{"roles": []interface{}{"a,admin", "b"}}}, want: "b,"},
		{name: "scalar group claim", tmpl: `{{.Claims.groups}}`, claims: map[string]interface{}{"groups": "x,admin"}, want: ""},
		{name: "scalar display name keeps comma", tmpl: `{{.Claims.name}}`, claims: map[string]interface{}{"name": "Doe, John"}, want: "Doe, John"},
		{name: "clean list", tmpl: join, claims: map[string]interface{}{"groups": []interface{}{"Domain Users", "dev"}}, want: "Domain Users,dev"},
		{name: "toJson keeps every value", tmpl: `{{get .Claims "groups" | toJson}}`, claims: map[string]interface{}{"groups": []interface{}{"CN=a,OU=b"}}, want: `["CN=a,OU=b"]`},
		{name: "toJson mixed with range is filtered", tmpl: join + `{{.Claims.groups | toJson}}`, claims: map[string]interface{}{"groups": []interface{}{"x,admin", "dev"}}, want: `dev["dev"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got string
			oidc := makeBearerOIDC(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("X-Test-Groups")
			}))
			parsed := template.Must(template.New("h").Funcs(headerTemplateFuncMap(claimsWhitelist(nil))).Option("missingkey=zero").Parse(tc.tmpl))
			oidc.headerTemplates = map[string]*template.Template{"X-Test-Groups": parsed}
			claims := defaultBearerClaims()
			for k, v := range tc.claims {
				claims[k] = v
			}
			token := makeBearerJWT(t, defaultBearerHeader(), claims)
			seedVerified(t, oidc, token, claims)

			req := httptest.NewRequest(http.MethodGet, "/api/work", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rw := httptest.NewRecorder()
			oidc.ServeHTTP(rw, req)

			if rw.Code != http.StatusOK {
				t.Fatalf("status=%d", rw.Code)
			}
			if got != tc.want {
				t.Fatalf("header=%q, want %q", got, tc.want)
			}
		})
	}
}
