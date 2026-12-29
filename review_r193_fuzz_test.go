package traefikoidc

import "testing"

// parseJWT reads attacker-controlled input and must never panic.
func FuzzParseJWTFuzz(f *testing.F) {
	seeds := []string{
		"",
		".",
		"a.b.c",
		"...",
		"eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.eyJzdWIiOiJ4In0.sig", // valid header+claims
		"$$$.$$$.$$$",
		"a\u202e.\nb.\t",
		"%%%",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, token string) {
		_, _ = parseJWT(token) // must not panic
	})
}
