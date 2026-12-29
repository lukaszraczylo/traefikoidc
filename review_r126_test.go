package traefikoidc

import (
	"testing"
	"time"
)

// An ID token whose aud array includes clientID among others is still an ID token.
func TestDetectTokenType_MultiAudienceIDToken(t *testing.T) {
	tObj := &TraefikOidc{clientID: "client-abc"}
	jwt := &JWT{Claims: map[string]interface{}{
		"aud": []interface{}{"client-abc", "api:resource"},
	}}
	if !tObj.detectTokenType(jwt, "raw.token") {
		t.Fatal("multi-audience token containing client_id must be classified as an ID token")
	}
}

// iat is optional (RFC 7519 4.1.6): Verify checks it only when present.
func TestJWTVerify_IatOptional(t *testing.T) {
	jwt := &JWT{
		Header: map[string]interface{}{"alg": "RS256"},
		Claims: map[string]interface{}{
			"iss": "https://issuer.example.com",
			"aud": "client-abc",
			"exp": float64(time.Now().Add(time.Hour).Unix()),
			"sub": "user-1",
			// intentionally no "iat"
		},
	}
	if err := jwt.Verify("https://issuer.example.com", "client-abc"); err != nil {
		t.Fatalf("token without optional iat claim must verify, got: %v", err)
	}
}

// The bearer path rejects an introspection result with a past exp even when active is true, like
// validateOpaqueToken.
func TestBearerIntrospection_ExpiredActiveRejected(t *testing.T) {
	expired := &IntrospectionResponse{Active: true, Exp: time.Now().Add(-time.Hour).Unix()}
	tObj := &TraefikOidc{introspectionCache: &stubIntrospectionCache{v: expired}, logger: NewLogger("debug")}
	if bErr := tObj.introspectOnBearerPath("tok"); bErr == nil {
		t.Fatal("an active-but-already-expired introspection result must be rejected on the bearer path")
	}
}
