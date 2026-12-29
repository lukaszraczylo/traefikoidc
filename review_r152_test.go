package traefikoidc

import (
	"testing"
)

// A configured allowedUserDomains entry also grants its subdomains.
func TestIsAllowedDomain_SubdomainGranted(t *testing.T) {
	tObj := &TraefikOidc{
		logger:             GetSingletonNoOpLogger(),
		allowedUserDomains: map[string]struct{}{"company.com": {}},
	}
	if !tObj.isAllowedDomain("user@mail.company.com") {
		t.Fatal("a subdomain of an allowed domain must be granted")
	}
	if !tObj.isAllowedDomain("user@a.b.company.com") {
		t.Fatal("a deep subdomain of an allowed domain must be granted")
	}
	if !tObj.isAllowedDomain("user@company.com") {
		t.Fatal("exact allowed domain must still be granted")
	}
	if tObj.isAllowedDomain("user@othercompany.com") {
		t.Fatal("a different domain sharing the suffix must NOT be granted")
	}
	if tObj.isAllowedDomain("user@badexample.com") {
		t.Fatal("a domain merely ending in the allowed one must NOT be granted")
	}
}
