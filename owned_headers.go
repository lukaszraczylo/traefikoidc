package traefikoidc

import (
	"io"
	"net/http"
	"strings"
)

// identityHeaders are the headers this middleware owns upstream. A client
// value must never reach the backend, on any forwarding path.
var identityHeaders = []string{
	"X-Forwarded-User",
	"X-User-Groups",
	"X-User-Roles",
	"X-Auth-Request-User",
	"X-Auth-Request-Redirect",
	"X-Auth-Request-Token",
}

// CGI-style upstreams read "_", "." and other token punctuation in a header
// name as "-".
var headerSeparators = strings.NewReplacer(
	"_", "-", ".", "-", "!", "-", "#", "-", "$", "-", "%", "-", "&", "-",
	"'", "-", "*", "-", "+", "-", "^", "-", "`", "-", "|", "-", "~", "-",
)

func foldHeaderName(name string) string {
	return strings.ToLower(headerSeparators.Replace(name))
}

// ownedHeaderNames returns the folded identity and configured header names.
// Authorization is the client's own credential and has its own setting.
func (t *TraefikOidc) ownedHeaderNames() map[string]bool {
	owned := make(map[string]bool, len(identityHeaders)+len(t.headerTemplates))
	for _, name := range identityHeaders {
		owned[foldHeaderName(name)] = true
	}
	for name := range t.headerTemplates {
		owned[foldHeaderName(name)] = true
	}
	delete(owned, "authorization")
	return owned
}

func deleteOwned(h http.Header, owned map[string]bool) {
	for name := range h {
		if owned[foldHeaderName(name)] {
			delete(h, name)
		}
	}
}

// stripOwnedHeaders removes client values for owned headers from the request
// headers and trailers. It must run before the middleware sets its own values.
func (t *TraefikOidc) stripOwnedHeaders(req *http.Request) {
	owned := t.ownedHeaderNames()
	deleteOwned(req.Header, owned)
	deleteOwned(req.Trailer, owned)
	// The server adds trailers, announced or not, when the body ends.
	if req.Body != nil && req.Body != http.NoBody && (req.ContentLength < 0 || len(req.Trailer) > 0) {
		req.Body = &trailerScrubber{body: req.Body, req: req, owned: owned}
	}
}

type trailerScrubber struct {
	body  io.ReadCloser
	req   *http.Request
	owned map[string]bool
}

func (s *trailerScrubber) Read(p []byte) (int, error) {
	n, err := s.body.Read(p)
	if err != nil {
		deleteOwned(s.req.Trailer, s.owned)
	}
	return n, err
}

func (s *trailerScrubber) Close() error {
	err := s.body.Close()
	deleteOwned(s.req.Trailer, s.owned)
	return err
}
