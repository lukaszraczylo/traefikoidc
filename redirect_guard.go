package traefikoidc

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

var (
	errRedirectDowngrade   = errors.New("redirect refused: https to http")
	errRedirectCredentials = errors.New("redirect refused: the request carries client credentials to another host")
)

// guardRedirects returns a copy of c that checks every redirect hop before the
// redirect policy of c.
func (t *TraefikOidc) guardRedirects(c *http.Client) *http.Client {
	next := c.CheckRedirect
	return &http.Client{
		Transport: c.Transport,
		Jar:       c.Jar,
		Timeout:   c.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := t.checkRedirectHop(req, via); err != nil {
				return err
			}
			if next != nil {
				return next(req, via)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
}

// checkRedirectHop applies to a redirect target the rules of a discovered
// endpoint. A hop on the host of the first request keeps the trust of that URL.
func (t *TraefikOidc) checkRedirectHop(req *http.Request, via []*http.Request) error {
	first, previous := via[0], via[len(via)-1]
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return fmt.Errorf("redirect refused: scheme %q", req.URL.Scheme)
	}
	if previous.URL.Scheme == "https" && req.URL.Scheme == "http" {
		return errRedirectDowngrade
	}
	if sameRedirectHost(first.URL, req.URL) {
		return nil
	}
	// Token, revocation, introspection and registration requests carry a
	// secret in the body or in Authorization. 307 and 308 resend the body.
	if (first.Method != http.MethodGet && first.Method != http.MethodHead) || first.Header.Get("Authorization") != "" {
		return errRedirectCredentials
	}
	if err := t.validateDiscoveredEndpoint(req.URL.String(), isLoopbackProviderURL(t.providerURL)); err != nil {
		return fmt.Errorf("redirect refused: %w", err)
	}
	return nil
}

// sameRedirectHost compares host names and ports, a default port being equal to none.
func sameRedirectHost(a, b *url.URL) bool {
	return strings.EqualFold(canonicalHost(a.Hostname()), canonicalHost(b.Hostname())) && redirectPort(a) == redirectPort(b)
}

func redirectPort(u *url.URL) string {
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return ""
	}
	return port
}
