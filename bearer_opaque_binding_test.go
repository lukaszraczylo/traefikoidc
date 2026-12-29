package traefikoidc

import (
	"testing"
	"time"
)

// Opaque bearer tokens accepted through introspection need the JWT path's gates:
// allowOpaqueTokens, client binding and logout invalidation.

// allowOpaqueTokens off rejects an opaque bearer token even when introspection reports it active.
func TestBearerOpaqueIntrospection_RequiresAllowOpaqueTokens(t *testing.T) {
	active := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: active},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         false, // default
		clientID:                  "my-client",
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("opaque bearer token must be rejected when allowOpaqueTokens is false, even with requireTokenIntrospection on")
	}
}

// With audience == clientID, a token for another client (client_id and aud) is rejected.
func TestBearerOpaqueIntrospection_RejectsForeignClient(t *testing.T) {
	foreign := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "other-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: foreign},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an introspected token issued to a different client_id must be rejected")
	}
}

// client_id matching this client authenticates.
func TestBearerOpaqueIntrospection_AcceptsOwnClientViaClientID(t *testing.T) {
	own := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: own},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
	}
	p, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr != nil {
		t.Fatalf("a token issued to this client_id must be accepted, got: %v", bErr)
	}
	if p.Identifier != "user-1" {
		t.Fatalf("expected identifier %q, got %q", "user-1", p.Identifier)
	}
}

// aud matching this client authenticates when client_id is omitted (optional in RFC 7662).
func TestBearerOpaqueIntrospection_AcceptsOwnClientViaAud(t *testing.T) {
	own := &IntrospectionResponse{Active: true, Sub: "user-1", Aud: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: own},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr != nil {
		t.Fatalf("a token whose aud contains this client_id must be accepted, got: %v", bErr)
	}
}

// A subject invalidated by backchannel logout is rejected although introspection says active. RFC
// 7662 defines no sid, so this matches by sub.
func TestBearerOpaqueIntrospection_InvalidatedSessionRejected(t *testing.T) {
	cache := NewCache()
	defer cache.Close()

	own := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: own},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		sessionInvalidationCache:  cache,
	}
	if err := tObj.invalidateSession("", "user-1"); err != nil {
		t.Fatalf("invalidateSession: %v", err)
	}

	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an introspected token for a subject invalidated by backchannel logout must be rejected")
	}
}

// A subject with no invalidation entry authenticates.
func TestBearerOpaqueIntrospection_NotYetInvalidatedAccepted(t *testing.T) {
	cache := NewCache()
	defer cache.Close()

	own := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: own},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		sessionInvalidationCache:  cache,
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr != nil {
		t.Fatalf("a subject with no invalidation entry must authenticate, got: %v", bErr)
	}
}

// The identifier comes from bearerIdentifierClaim and sanitizeBearerIdentifier, not always sub.
func TestBearerOpaqueIntrospection_UsesBearerIdentifierClaim(t *testing.T) {
	own := &IntrospectionResponse{Active: true, Sub: "user-1", Username: "svc-account", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: own},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		bearerIdentifierClaim:     "username",
	}
	p, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr != nil {
		t.Fatalf("unexpected error: %v", bErr)
	}
	if p.Identifier != "svc-account" {
		t.Fatalf("expected identifier from configured claim %q, got %q", "username", p.Identifier)
	}
}

// maxTokenAge bounds the introspected iat.
func TestBearerOpaqueIntrospection_MaxTokenAgeEnforced(t *testing.T) {
	stale := &IntrospectionResponse{
		Active:   true,
		Sub:      "user-1",
		ClientID: "my-client",
		Iat:      time.Now().Add(-2 * time.Hour).Unix(),
	}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: stale},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		maxTokenAge:               time.Hour,
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an introspected token whose iat is older than maxTokenAge must be rejected")
	}
}

// With maxTokenAge > 0 a response without iat fails closed.
func TestBearerOpaqueIntrospection_MissingIatRejectedWithMaxTokenAge(t *testing.T) {
	noIat := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client"} // Iat left zero
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: noIat},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		maxTokenAge:               24 * time.Hour,
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an introspected opaque token with no iat must be rejected when maxTokenAge is set, matching enforceIatAge's fail-closed contract on the JWT path")
	}
}

// A logout recorded only by sid (front-channel, or a logout token with only sid) revokes an opaque
// token whose introspection carries that sid.
func TestBearerOpaqueIntrospection_SidOnlyLogoutRejected(t *testing.T) {
	cache := NewCache()
	defer cache.Close()

	withSid := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client", Sid: "session-1"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: withSid},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		sessionInvalidationCache:  cache,
	}
	if err := tObj.invalidateSession("session-1", ""); err != nil {
		t.Fatalf("invalidateSession: %v", err)
	}

	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an introspected token whose sid was invalidated by a sid-only (front-channel) logout must be rejected, when the introspection response carries that sid")
	}
}

// A token blacklisted by RevokeToken (as handleLogout does) is rejected although the IdP still
// reports it active.
func TestBearerOpaqueIntrospection_RevokedTokenRejected(t *testing.T) {
	blacklist := NewCache()
	defer blacklist.Close()

	active := &IntrospectionResponse{Active: true, Sub: "victim", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: active},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		tokenBlacklist:            blacklist,
		tokenCache:                NewTokenCache(),
	}
	defer tObj.tokenCache.Close()

	const token = "opaque-victim-token"
	tObj.RevokeToken(token)

	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection(token)
	if bErr == nil {
		t.Fatal("an opaque bearer token blacklisted by RevokeToken (logout) must be rejected, even though introspection still reports it active")
	}
	if bErr.kind != bearerErrTokenInactive {
		t.Fatalf("want bearerErrTokenInactive (401), got kind %v", bErr.kind)
	}
}

// A blacklisted jti is rejected unless disableReplayDetection is set.
func TestBearerOpaqueIntrospection_BlacklistedJtiRejected(t *testing.T) {
	blacklist := NewCache()
	defer blacklist.Close()
	blacklist.Set("revoked-jti-1", true, time.Hour)

	withJti := &IntrospectionResponse{Active: true, Sub: "victim", ClientID: "my-client", Jti: "revoked-jti-1"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: withJti},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		tokenBlacklist:            blacklist,
	}

	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an opaque bearer token whose introspection jti is blacklisted must be rejected")
	}
	if bErr.kind != bearerErrTokenInactive {
		t.Fatalf("want bearerErrTokenInactive (401), got kind %v", bErr.kind)
	}
}

// disableReplayDetection turns the jti check off. Only the jti is blacklisted, not the raw token.
func TestBearerOpaqueIntrospection_BlacklistedJtiIgnoredWhenReplayDetectionDisabled(t *testing.T) {
	blacklist := NewCache()
	defer blacklist.Close()
	blacklist.Set("revoked-jti-1", true, time.Hour)

	withJti := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client", Jti: "revoked-jti-1"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: withJti},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		tokenBlacklist:            blacklist,
		disableReplayDetection:    true,
	}

	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr != nil {
		t.Fatalf("a blacklisted jti must be ignored when disableReplayDetection is true, got: %v", bErr)
	}
}

// A future nbf in the introspection response is rejected.
func TestBearerOpaqueIntrospection_NbfFutureRejected(t *testing.T) {
	notYetValid := &IntrospectionResponse{
		Active:   true,
		Sub:      "user-1",
		ClientID: "my-client",
		Nbf:      time.Now().Add(time.Hour).Unix(),
	}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: notYetValid},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr == nil {
		t.Fatal("an introspected token with nbf in the future must be rejected")
	}
	if bErr.kind != bearerErrTokenInactive {
		t.Fatalf("want bearerErrTokenInactive (401), got kind %v", bErr.kind)
	}
}

// bearerIdentifierClaim can name any IntrospectionResponse member.
func TestBearerOpaqueIntrospection_UsesClientIDClaim(t *testing.T) {
	own := &IntrospectionResponse{Active: true, Sub: "user-1", ClientID: "my-client"}
	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionCache:        &stubIntrospectionCache{v: own},
		requireTokenIntrospection: true,
		allowOpaqueTokens:         true,
		clientID:                  "my-client",
		bearerIdentifierClaim:     "client_id",
	}
	p, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-token")
	if bErr != nil {
		t.Fatalf("unexpected error: %v", bErr)
	}
	if p.Identifier != "my-client" {
		t.Fatalf("expected identifier from configured claim %q, got %q", "client_id", p.Identifier)
	}
}
