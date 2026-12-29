package traefikoidc

import "testing"

// Group, role and identifier values in comma-joined headers reject quotes and braces as well as ,
// ; =. Free-form templated headers allow them.
func TestR168_HeaderClaimValueRejectsQuotesAndBraces(t *testing.T) {
	quoted := []string{`grp"a`, `grp{`, `grp}`, `adm"in`, `a{b}c`, `"}`, `x"`}
	for _, v := range quoted {
		if _, ok := sanitizeHeaderClaimValue(v, 256); ok {
			t.Errorf("delimited header value %q must be rejected (quote/brace would break a downstream list parser)", v)
		}
	}

	// Identifiers follow the same rule.
	ids := []string{`sub"1`, `u{r}`, `x}y`, `a"b"c`}
	for _, v := range ids {
		if _, err := sanitizeBearerIdentifier(v, 256); err == nil {
			t.Errorf("identifier %q must be rejected (quote/brace)", v)
		}
	}

	// A realistic identifier passes.
	if _, ok := sanitizeHeaderClaimValue("user-42@example.com", 256); !ok {
		t.Error("clean identifier must pass claim sanitization")
	}
}
