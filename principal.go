// Package traefikoidc: principal is the identity, tokens and claims from the
// session or bearer path, so both share one post-auth pipeline.
package traefikoidc

// principalSource is the auth path of a principal.
type principalSource int

const (
	sourceSession principalSource = iota
	sourceBearer
)

// principal is the value passed to forwardAuthorized.
type principal struct {
	Claims       map[string]interface{}
	Identifier   string
	Subject      string
	ClientID     string
	AccessToken  string
	IDToken      string
	RefreshToken string
	Source       principalSource
}

// buildPrincipalFromSession converts a session without writing to it, or returns
// nil without a usable identity.
func (t *TraefikOidc) buildPrincipalFromSession(session *SessionData) *principal {
	if session == nil {
		return nil
	}
	identifier := session.GetUserIdentifier()
	if identifier == "" {
		return nil
	}

	var claims map[string]interface{}
	if idToken := session.GetIDToken(); idToken != "" && t.extractClaimsFunc != nil {
		// Best-effort: cached on the session, never blocking.
		claims, _ = session.GetIDTokenClaims(t.extractClaimsFunc) // Safe to ignore: claims-error path handled by header-template branch
	}

	return &principal{
		Source:       sourceSession,
		Identifier:   identifier,
		AccessToken:  session.GetAccessToken(),
		IDToken:      session.GetIDToken(),
		RefreshToken: session.GetRefreshToken(),
		Claims:       claims,
	}
}
