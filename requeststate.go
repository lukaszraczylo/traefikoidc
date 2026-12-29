// Package traefikoidc provides OIDC authentication middleware for Traefik.
// requestState bundles read-mostly fields for a single ServeHTTP call.
package traefikoidc

import "net/http"

// requestState holds values that are constant within one request: the metadata
// snapshot and the session fields, read under one RLock, because under Yaegi every
// lock costs milliseconds. One goroutine owns it.
type requestState struct {
	// Globals snapshotted once.
	metadata *MetadataSnapshot

	// SessionData fields snapshotted under one RLock. The pointer to the
	// SessionData is retained so handlers that genuinely need to mutate
	// (Save, Clear, etc.) still have access.
	session *SessionData

	authenticated    bool
	accessToken      string
	idToken          string
	refreshToken     string
	userIdentifier   string
	createdAtUnixSec int64

	// accessTokenExpiresAt is the recorded access-token expiry (unix); 0 when
	// unknown.
	accessTokenExpiresAt int64

	// Output: scheme/host/redirect path determined at top of ServeHTTP.
	scheme      string
	host        string
	redirectURL string

	// Carry the next handler so forwardAuthorized doesn't need to close over t.
	next http.Handler
}

// captureSession populates requestState's SessionData-derived fields under a
// single RLock of sd.sessionMutex. Returns the populated rs for chaining.
// captureSession fills the session fields under one RLock of sd.sessionMutex.
func (rs *requestState) captureSession(sd *SessionData) *requestState {
	if sd == nil {
		return rs
	}
	rs.session = sd
	sd.sessionMutex.RLock()
	rs.authenticated = sd.getAuthenticatedUnsafe()
	rs.accessToken = sd.getAccessTokenUnsafe()
	rs.idToken = sd.getIDTokenUnsafe()
	rs.refreshToken = sd.getRefreshTokenUnsafe()
	rs.userIdentifier = sd.getUserIdentifierUnsafe()
	rs.createdAtUnixSec = sd.getCreatedAtUnsafe()
	rs.accessTokenExpiresAt = sd.getAccessTokenExpiresAtUnsafe()
	sd.sessionMutex.RUnlock()
	return rs
}
