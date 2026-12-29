package traefikoidc

import (
	"testing"
	"time"
)

// An introspection token_type of refresh token must not be accepted as a bearer access token (RFC
// 7662).
func TestBearerIntrospection_RefreshTokenTypeRejected(t *testing.T) {
	refresh := &IntrospectionResponse{Active: true, TokenType: "refresh_token"}
	tObj := &TraefikOidc{
		introspectionCache: &stubIntrospectionCache{v: refresh},
		logger:             newNoOpLogger(),
		clientID:           "client-abc", // audience is empty, so it cannot discriminate
	}
	if bErr := tObj.introspectOnBearerPath("tok"); bErr == nil {
		t.Fatal("an active introspection result classified as a refresh token must be rejected on the bearer path")
	}
}

// access_token and an omitted type pass.
func TestBearerIntrospection_AccessTokenTypeAccepted(t *testing.T) {
	for name, tt := range map[string]string{
		"access_token": "access_token",
		"omitted":      "",
	} {
		t.Run(name, func(t *testing.T) {
			resp := &IntrospectionResponse{Active: true, TokenType: tt, Aud: "https://api.example.com"}
			tObj := &TraefikOidc{
				introspectionCache: &stubIntrospectionCache{v: resp},
				logger:             newNoOpLogger(),
				clientID:           "client-abc",
				audience:           "https://api.example.com",
			}
			if bErr := tObj.introspectOnBearerPath("tok"); bErr != nil {
				t.Fatalf("an active access-token/introspection result must pass, got: %v", bErr)
			}
		})
	}
}

// The same check on the session path (validateOpaqueToken).
func TestOpaqueToken_RefreshTokenTypeRejected(t *testing.T) {
	refresh := &IntrospectionResponse{Active: true, TokenType: "refresh_token"}
	tObj := &TraefikOidc{
		introspectionCache: &stubIntrospectionCache{v: refresh},
		logger:             newNoOpLogger(),
		clientID:           "client-abc", // audience is empty, so it cannot discriminate
		allowOpaqueTokens:  true,
		introspectionURL:   "https://introspect.example.com/introspect",
	}
	if err := tObj.validateOpaqueToken("tok"); err == nil {
		t.Fatal("an opaque refresh token must be rejected by validateOpaqueToken (token_type mismatch)")
	}
}

// A non-positive interval is normalized, since time.NewTicker panics on it inside the goroutine.
func TestBackgroundTask_ZeroIntervalNoPanic(t *testing.T) {
	bt := NewBackgroundTask("r149-zero", 0, func() {}, newNoOpLogger())
	bt.Start()
	// Let the goroutine reach NewTicker.
	time.Sleep(20 * time.Millisecond)
	bt.Stop()

	bt2 := NewBackgroundTask("r149-normal", time.Hour, func() {}, newNoOpLogger())
	bt2.Start()
	time.Sleep(5 * time.Millisecond)
	bt2.Stop()
}
