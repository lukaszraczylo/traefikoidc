package traefikoidc

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStreamTokensValidPerProvider(t *testing.T) {
	const azure = "https://login.microsoftonline.com/tenant/v2.0"
	const generic = "https://provider.example.com"
	jwt := func(header string, exp time.Time, name string) string {
		enc := base64.RawURLEncoding.EncodeToString
		return enc([]byte(header)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d,"n":%q}`, exp.Unix(), name))) + "." + enc([]byte(strings.Repeat("s", 64)))
	}
	plain, msNonce := `{"alg":"RS256"}`, `{"alg":"RS256","nonce":"x"}`
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	good, bad := jwt(plain, later, "good"), jwt(plain, later, "bad")

	cases := []struct {
		name, issuer, access, id string
		accessErr                error
		strict, want             bool
	}{
		{name: "azure: verifiable access token is enough", issuer: azure, access: good, id: bad, want: true},
		{name: "azure: ID token covers a failing access token", issuer: azure, access: bad, id: good, want: true},
		{name: "azure: both fail", issuer: azure, access: bad, id: bad},
		{name: "azure: unverifiable access token relies on the ID token", issuer: azure, access: jwt(msNonce, later, "ms"), id: good, want: true},
		{name: "azure: unverifiable access token, bad ID token", issuer: azure, access: jwt(msNonce, later, "ms"), id: bad},
		{name: "azure: unverifiable access token alone, unexpired", issuer: azure, access: jwt(msNonce, later, "ms"), want: true},
		{name: "azure: unverifiable access token alone, expired", issuer: azure, access: jwt(msNonce, earlier, "ms")},
		{name: "azure: opaque access token", issuer: azure, access: "opaque-access-token-1234567890", id: good, want: true},
		{name: "generic: ID token is required to verify", issuer: generic, access: good, id: bad},
		{name: "generic: lenient audience", issuer: generic, access: bad, id: good, accessErr: errInvalidAudience, want: true},
		{name: "generic: strict audience", issuer: generic, access: bad, id: good, accessErr: errInvalidAudience, strict: true},
		{name: "google: access token alone", issuer: "https://accounts.google.com", access: good, want: true},
		{name: "no token", issuer: generic},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sm := createTestSessionManager(t)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			session, err := sm.GetSession(req)
			if err != nil {
				t.Fatal(err)
			}
			defer session.returnToPoolSafely()
			session.SetAccessToken(c.access)
			session.SetIDToken(c.id)
			if session.GetAccessToken() != c.access || session.GetIDToken() != c.id {
				t.Fatal("fixture tokens were not stored")
			}
			o := &TraefikOidc{
				issuerURL:                c.issuer,
				logger:                   GetSingletonNoOpLogger(),
				strictAudienceValidation: c.strict,
				tokenVerifier: &EnhancedMockTokenVerifier{VerifyFunc: func(token string) error {
					if token == bad {
						if c.accessErr != nil && token == c.access {
							return fmt.Errorf("claims: %w", c.accessErr)
						}
						return errors.New("signature verification failed")
					}
					return nil
				}},
			}
			if got := o.streamTokensValid(session); got != c.want {
				t.Errorf("streamTokensValid = %v, want %v", got, c.want)
			}
		})
	}
}
