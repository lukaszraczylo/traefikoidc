package traefikoidc

import (
	"net/http"
	"net/http/httptest"

	"github.com/stretchr/testify/require"
)

// An email with email_verified=false must not pass email or domain authorization.
func (s *AuthFlowBehaviourSuite) TestR93CallbackRejectsUnverifiedEmail() {
	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		0,
		s.logger,
	)
	s.Require().NoError(err)
	defer sessionManager.Shutdown()
	s.tOidc.sessionManager = sessionManager
	// Allow all users, so only verification can block.
	s.tOidc.allowedUsers = nil
	s.tOidc.allowedUserDomains = nil

	nonce := "test-nonce-12345"
	idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.signature"

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  "access-token-value",
			RefreshToken: "refresh-token-value",
			IDToken:      idToken,
			ExpiresIn:    3600,
		},
	}
	s.tOidc.tokenExchanger = mockExchanger
	s.tOidc.tokenVerifier = &EnhancedMockTokenVerifier{Err: nil}

	// The IdP reports the email unverified.
	s.tOidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
		return map[string]interface{}{
			"sub":            "1234567890",
			"email":          "attacker@example.com",
			"email_verified": false,
			"nonce":          nonce,
		}, nil
	}

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce(nonce)
	session.SetIncomingPath("/original/protected/path")
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	// 403
	s.Equal(http.StatusForbidden, rw2.Code, "callback must reject email_verified=false for email-based authorization")
}

// email_verified absent or true is admitted.
func (s *AuthFlowBehaviourSuite) TestR93CallbackAdmitsVerifiedOrAbsentEmail() {
	for _, tc := range []struct {
		name          string
		emailVerified interface{}
	}{
		{"absent", nil},
		{"true", true},
	} {
		s.Run(tc.name, func() {
			require := require.New(s.T())
			sessionManager, err := NewSessionManager(
				"test-encryption-key-32-bytes-long!!",
				false,
				"",
				"",
				0,
				s.logger,
			)
			require.NoError(err)
			defer sessionManager.Shutdown()
			s.tOidc.sessionManager = sessionManager
			s.tOidc.allowedUsers = nil
			s.tOidc.allowedUserDomains = nil

			nonce := "test-nonce-12345"
			idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.signature"

			s.tOidc.tokenExchanger = &EnhancedMockTokenExchanger{
				ExchangeResponse: &TokenResponse{
					AccessToken:  "access-token-value",
					RefreshToken: "refresh-token-value",
					IDToken:      idToken,
					ExpiresIn:    3600,
				},
			}
			s.tOidc.tokenVerifier = &EnhancedMockTokenVerifier{Err: nil}
			s.tOidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
				claims := map[string]interface{}{
					"sub":   "1234567890",
					"email": "user@example.com",
					"nonce": nonce,
				}
				if tc.emailVerified != nil {
					claims["email_verified"] = tc.emailVerified
				}
				return claims, nil
			}

			csrfToken := "valid-csrf-token"
			req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
			rw := httptest.NewRecorder()

			session, err := sessionManager.GetSession(req)
			require.NoError(err)
			session.SetCSRF(csrfToken)
			session.SetNonce(nonce)
			session.SetIncomingPath("/original/protected/path")
			require.NoError(session.Save(req, rw))
			session.returnToPoolSafely()

			req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
			for _, cookie := range rw.Result().Cookies() {
				req2.AddCookie(cookie)
			}
			rw2 := httptest.NewRecorder()

			s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

			require.Equal(http.StatusFound, rw2.Code, "case %s: verified/absent email must be admitted", tc.name)
		})
	}
}
