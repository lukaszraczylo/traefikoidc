package utils

import "testing"

// sanitizeForwardedHost rejects path delimiters ('/', '?', '#', '@'), which would
// reach redirect_uri. Host characters and IPv6 brackets pass.
func TestR176_SanitizeForwardedHostRejectsPathDelimiters(t *testing.T) {
	valid := []string{
		"example.com",
		"example.com:8443",
		"api.v2.example.co.uk",
		"10.0.0.1",
		"[2001:db8::1]",
		"[fe80::1]:8080",
	}
	for _, in := range valid {
		if got := sanitizeForwardedHost(in); got != in {
			t.Fatalf("valid host %q was rejected: got %q", in, got)
		}
	}

	invalid := []string{
		"example.com/path", // path injection
		"example.com?x=1",  // query injection
		"example.com#frag", // fragment injection
		"user@example.com", // userinfo injection
		"example.com\\path",
		"example.com /evil", // embedded space + path
	}
	for _, in := range invalid {
		if got := sanitizeForwardedHost(in); got != "" {
			t.Fatalf("host %q must be rejected (delimiter would poison the redirect base), got %q", in, got)
		}
	}
}
