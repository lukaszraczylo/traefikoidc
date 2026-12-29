package traefikoidc

import (
	"bytes"
	"strings"
	"testing"
	"text/template"
)

// Header validation must accept the documented claim-join pattern ({{range}}/{{if}} over claims)
// and literal values without {{ }}, while still blocking dangerous templates (issue #149). A
// rejected header config surfaces in Traefik only as "invalid handler type: <nil>".

// issue149BaseConfig is a valid config without headers. Validate does no network I/O.
func issue149BaseConfig() *Config {
	return &Config{
		ProviderURL:          "https://provider.example.com",
		ClientID:             "frigate-client",
		ClientSecret:         "frigate-client-secret",
		CallbackURL:          "/oauth2/callback",
		SessionEncryptionKey: "0123456789abcdef0123456789abcdef0123456789",
		RateLimit:            100,
		Scopes:               []string{"openid", "profile", "email", "groups"},
	}
}

// The issue's three headers, after file-provider un-escaping, validate.
func TestIssue149_HeadersConfigValidates(t *testing.T) {
	cfg := issue149BaseConfig()
	cfg.Headers = []TemplatedHeader{
		{Name: "X-Forwarded-Preferred-Username", Value: `{{.Claims.preferred_username}}`},
		{Name: "X-Forwarded-Groups", Value: `{{range $i, $e := .Claims.groups}}{{if $i}},{{end}}{{$e}}{{end}}`},
		{Name: "X-Proxy-Secret", Value: `super-secret-shared-value`},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("issue #149 headers config must validate after the fix, got: %v", err)
	}
}

// The relaxed validator accepts range/if joins over claims and still blocks dangerous templates
// and non-whitelisted claims.
func TestIssue149_TemplateSecurityBoundary(t *testing.T) {
	cases := []struct {
		name       string
		template   string
		shouldFail bool
	}{
		// --- allowed: documented, safe patterns ---
		{"direct claim", `{{.Claims.preferred_username}}`, false},
		{"documented groups join", `{{range $i, $e := .Claims.groups}}{{if $i}},{{end}}{{$e}}{{end}}`, false},
		{"documented roles join", `{{range $i, $e := .Claims.roles}}{{if $i}},{{end}}{{$e}}{{end}}`, false},
		{"simple range over claims", `{{range .Claims.groups}}{{.}} {{end}}`, false},
		{"default over claim", `{{default "none" .Claims.email}}`, false},
		{"access token", `{{.AccessToken}}`, false},
		{"refresh token", `{{.RefreshToken}}`, false},
		{"get over claim", `{{get .Claims "email"}}`, false},
		{"get with leading space (issue #148)", `{{ get .Claims "email" }}`, false},
		{"with over claim field", `{{with .Claims.email}}{{.}}{{end}}`, false},
		{"id token IdToken spelling", `{{.IdToken}}`, false}, // documented spelling
		{"id token IDToken spelling", `{{.IDToken}}`, false}, // actual data key

		// --- blocked: with over the bare Claims map leaks arbitrary fields ---
		{"with over bare claims map", `{{with .Claims}}{{.password}}{{end}}`, true},

		// --- blocked: dangerous control and functions ---
		{"range over non-claims data", `{{range .Items}}{{.}}{{end}}`, true},
		{"call function", `{{call .Func}}`, true},
		{"define template", `{{define "x"}}{{.}}{{end}}`, true},
		{"template inclusion", `{{template "other"}}`, true},
		{"printf", `{{printf "%s" .}}`, true},

		// --- blocked: non-whitelisted claims, also via range ---
		{"non-whitelisted claim direct", `{{.Claims.password}}`, true},
		{"non-whitelisted claim via range", `{{range $i, $e := .Claims.ssn}}{{$e}}{{end}}`, true},
		{"no recognized variable", `{{.Unknown}}`, true},

		// --- blocked: range over the whole Claims map; a decoy {{.Claims.sub}} must not launder
		// it ---
		{"whole claims map dump via range", `{{range .Claims}}{{.}} {{end}}{{.Claims.sub}}`, true},
		{"claims keys dump via range assign", `{{range $k, $v := .Claims}}{{$k}} {{end}}{{.Claims.sub}}`, true},
		// --- blocked: newline-obfuscated actions ---
		{"newline-obfuscated range over map", "{{\nrange .Claims}}{{.}}{{end}}{{.Claims.sub}}", true},
		{"newline-obfuscated index exfil", "{{\nindex .Claims \"password\"}}{{.Claims.sub}}", true},

		// --- blocked: rendering the whole root or Claims map, even with a decoy claim ---
		{"whole claims map render", `{{.Claims}}`, true},
		{"whole root render dot", `{{.}}`, true},
		{"whole root render dollar", `{{$}}`, true},
		{"root claims via dollar", `{{$.Claims}}`, true},
		{"decoy plus root dump", `{{.Claims.email}}{{.}}`, true},
		{"decoy plus map dump", `{{.Claims.email}}{{.Claims}}`, true},
		{"var-laundered map dump", `{{$x := .Claims}}{{$x}}{{.Claims.sub}}`, true},
		{"index builtin blocked", `{{index .Claims "password"}}`, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTemplateSecure(tc.template, nil)
			if tc.shouldFail && err == nil {
				t.Fatalf("expected %q to be rejected, but it passed", tc.template)
			}
			if !tc.shouldFail && err != nil {
				t.Fatalf("expected %q to be allowed, but it was rejected: %v", tc.template, err)
			}
		})
	}
}

// The documented groups join renders a comma-separated string that passes the header sanitizer.
// Parse options mirror those in NewWithContext.
func TestIssue149_GroupsTemplateRendersForwardableValue(t *testing.T) {
	const tmplStr = `{{range $i, $e := .Claims.groups}}{{if $i}},{{end}}{{$e}}{{end}}`

	tmpl, err := template.New("X-Forwarded-Groups").Option("missingkey=zero").Parse(tmplStr)
	if err != nil {
		t.Fatalf("documented groups template must parse: %v", err)
	}

	data := map[string]any{
		"Claims": map[string]any{
			"groups": []any{"admin", "users", "viewers"},
		},
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("groups template must execute: %v", err)
	}
	if got := buf.String(); got != "admin,users,viewers" {
		t.Fatalf("groups render mismatch: got %q want %q", got, "admin,users,viewers")
	}

	// Commas are not control or bidi runes, so the value survives the injection guard.
	if reason := headerValueReason(buf.String(), headerTemplateMaxLen); reason != "" {
		t.Fatalf("rendered groups header was dropped by sanitizer: %s", reason)
	}
}

// The runtime get helper must not return a non-whitelisted claim, a raw token or the whole data
// map, since validateTemplateSecure accepts get syntactically.
func TestIssue149_GetEnforcesClaimsWhitelist(t *testing.T) {
	data := map[string]any{
		"AccessToken":  "AT-SECRET",
		"IDToken":      "IDT",
		"IdToken":      "IDT",
		"RefreshToken": "RT-SECRET",
		"Claims": map[string]any{
			"email":    "e@x.com",
			"password": "PW-SECRET",
			"ssn":      "123-45-6789",
		},
	}
	fns := headerTemplateFuncMap(nil)
	render := func(tmplStr string) string {
		tmpl := template.Must(template.New("h").Funcs(fns).Option("missingkey=zero").Parse(tmplStr))
		var b bytes.Buffer
		if err := tmpl.Execute(&b, data); err != nil {
			t.Fatalf("execute %q: %v", tmplStr, err)
		}
		return b.String()
	}

	// Every attempt renders empty or the default.
	leaky := map[string]string{
		"get non-whitelisted claim": `{{get .Claims "password"}}`,
		"get ssn":                   `{{get .Claims "ssn"}}`,
		"get raw token off root":    `{{get . "AccessToken"}}`,
		"get whole claims map":      `{{get . "Claims"}}`,
		"default wrapping get(ssn)": `{{default "none" (get .Claims "ssn")}}`,
	}
	for name, tmplStr := range leaky {
		t.Run(name, func(t *testing.T) {
			got := render(tmplStr)
			for _, secret := range []string{"PW-SECRET", "AT-SECRET", "RT-SECRET", "123-45-6789"} {
				if strings.Contains(got, secret) {
					t.Fatalf("%q leaked %q (rendered %q)", tmplStr, secret, got)
				}
			}
		})
	}

	// A whitelisted claim resolves via get.
	if got := render(`{{get .Claims "email"}}`); got != "e@x.com" {
		t.Fatalf(`get of whitelisted "email" must work, got %q`, got)
	}
}

// {{.IdToken}} and {{.IDToken}} both resolve to the ID token.
func TestIssue149_IdTokenBothSpellingsRender(t *testing.T) {
	data := map[string]any{"IDToken": "IDT-REAL", "IdToken": "IDT-REAL"}
	for _, tmplStr := range []string{`{{.IdToken}}`, `{{.IDToken}}`} {
		if err := validateTemplateSecure(tmplStr, nil); err != nil {
			t.Fatalf("%q must validate: %v", tmplStr, err)
		}
		tmpl := template.Must(template.New("h").Option("missingkey=zero").Parse(tmplStr))
		var b bytes.Buffer
		if err := tmpl.Execute(&b, data); err != nil {
			t.Fatalf("execute %q: %v", tmplStr, err)
		}
		if b.String() != "IDT-REAL" {
			t.Fatalf("%q rendered %q, want IDT-REAL", tmplStr, b.String())
		}
	}
}

// allowedClaims makes a custom claim valid and renderable, by direct access and get.
func TestIssue149_AllowedClaimsExtendsWhitelist(t *testing.T) {
	const custom = "employee_id"

	base := issue149BaseConfig()
	base.Headers = []TemplatedHeader{{Name: "X-Emp", Value: `{{.Claims.employee_id}}`}}
	if err := base.Validate(); err == nil {
		t.Fatalf("custom claim %q must be rejected without allowedClaims", custom)
	}

	// With allowedClaims both forms validate.
	cfg := issue149BaseConfig()
	cfg.AllowedClaims = []string{custom}
	cfg.Headers = []TemplatedHeader{
		{Name: "X-Emp", Value: `{{.Claims.employee_id}}`},
		{Name: "X-Emp-Get", Value: `{{get .Claims "employee_id"}}`},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("allowedClaims must permit %q, got: %v", custom, err)
	}

	// Validation and the runtime get share one whitelist.
	whitelist := claimsWhitelist(cfg.AllowedClaims)
	if err := validateTemplateSecure(`{{get .Claims "employee_id"}}`, whitelist); err != nil {
		t.Fatalf("get on allowed custom claim must validate: %v", err)
	}
	fns := headerTemplateFuncMap(whitelist)
	tmpl := template.Must(template.New("h").Funcs(fns).Option("missingkey=zero").Parse(`{{get .Claims "employee_id"}}`))
	var b bytes.Buffer
	if err := tmpl.Execute(&b, map[string]any{"Claims": map[string]any{"employee_id": "E-42"}}); err != nil {
		t.Fatalf("render: %v", err)
	}
	if b.String() != "E-42" {
		t.Fatalf("runtime get of allowed claim rendered %q, want E-42", b.String())
	}

	// An unlisted claim stays rejected.
	if err := validateTemplateSecure(`{{.Claims.ssn}}`, whitelist); err == nil {
		t.Fatal("non-allowed claim ssn must still be rejected")
	}
}

// Literal header values and malformed delimiters in Config.Validate.
func TestIssue149_StaticAndDelimiterHandling(t *testing.T) {
	cases := []struct {
		name        string
		value       string
		shouldFail  bool
		errContains string
	}{
		{"static literal secret", `super-secret-shared-value`, false, ""},
		{"static with equals/base64", `AAAA1234==`, false, ""},
		{"static with CRLF is rejected", "line1\r\nline2", true, "invalid characters"},
		{"unbalanced open only", `{{.Claims.email`, true, "unbalanced template delimiters"},
		{"unbalanced close only", `.Claims.email}}`, true, "unbalanced template delimiters"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := issue149BaseConfig()
			cfg.Headers = []TemplatedHeader{{Name: "X-Test", Value: tc.value}}
			err := cfg.Validate()
			if tc.shouldFail {
				if err == nil {
					t.Fatalf("expected value %q to be rejected, but it passed", tc.value)
				}
				if tc.errContains != "" && !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("expected error to contain %q, got: %v", tc.errContains, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected value %q to be allowed, but it was rejected: %v", tc.value, err)
			}
		})
	}
}
