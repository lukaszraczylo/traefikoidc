package traefikoidc

import "testing"

// The JOSE header parser must never panic on attacker-controlled input.
func FuzzParseBearerJOSEHeader(f *testing.F) {
	seeds := []string{
		"",
		"...",
		"abc.def.ghi",
		"eyJhbGciOiJSUzI1NiIsImtpZCI6ImtpZDEifQ.sig.sig", // alg=RS256 kid=kid1
		"::",
		"snapshot=",
		"a,b.zzz",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, token string) {
		parseBearerJOSEHeader(token)
	})
}

// The identifier sanitizer returns a clean value or a *bearerError, never panics.
func FuzzSanitizeBearerIdentifier(f *testing.F) {
	seeds := []string{
		"",
		"alice",
		"user,group=admin",
		"a\u202eb\u202c",
		"\t \n",
		"verylongidentifier-padding-padding-padding-padding",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		id, berr := sanitizeBearerIdentifier(raw, 256)
		if berr == nil && id == "" {
			t.Fatalf("sanitize ok but empty identifier for %q", raw)
		}
	})
}
