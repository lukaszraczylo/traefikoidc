package traefikoidc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/suite"
)

// Authentication flow behavior with enhanced mocks.
type AuthFlowBehaviourSuite struct {
	suite.Suite
	tOidc   *TraefikOidc
	logger  *Logger
	session *SessionData
}

func (s *AuthFlowBehaviourSuite) SetupTest() {
	s.logger = NewLogger("error")

	s.tOidc = &TraefikOidc{
		logger:              s.logger,
		enablePKCE:          false,
		userIdentifierClaim: "email",
		authURL:             "https://auth.example.com/authorize",
	}
}

func (s *AuthFlowBehaviourSuite) TearDownTest() {
	s.tOidc = nil
	s.session = nil
}

func (s *AuthFlowBehaviourSuite) TestValidateRedirectCount_UnderLimit() {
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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	defer session.returnToPoolSafely()

	// The redirect limit is 5.
	session.mainSession.Values["redirect_count"] = 2

	err = s.tOidc.validateRedirectCount(session, rw, req)

	s.NoError(err)

	s.Equal(3, session.GetRedirectCount())
}

func (s *AuthFlowBehaviourSuite) TestValidateRedirectCount_AtLimit() {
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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	defer session.returnToPoolSafely()

	session.mainSession.Values["redirect_count"] = 5

	err = s.tOidc.validateRedirectCount(session, rw, req)

	s.Error(err)
	s.Contains(err.Error(), "redirect limit exceeded")

	s.Equal(0, session.GetRedirectCount())
}

func (s *AuthFlowBehaviourSuite) TestValidateRedirectCount_OverLimit() {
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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	defer session.returnToPoolSafely()

	session.mainSession.Values["redirect_count"] = 10

	err = s.tOidc.validateRedirectCount(session, rw, req)

	s.Error(err)
	s.Contains(err.Error(), "redirect limit exceeded")

	s.Equal(http.StatusLoopDetected, rw.Code)
}

func (s *AuthFlowBehaviourSuite) TestGeneratePKCEParameters_Disabled() {
	s.tOidc.enablePKCE = false

	verifier, challenge, err := s.tOidc.generatePKCEParameters()

	s.NoError(err)
	s.Empty(verifier)
	s.Empty(challenge)
}

func (s *AuthFlowBehaviourSuite) TestGeneratePKCEParameters_Enabled() {
	s.tOidc.enablePKCE = true

	verifier, challenge, err := s.tOidc.generatePKCEParameters()

	s.NoError(err)
	s.NotEmpty(verifier)
	s.NotEmpty(challenge)
	// RFC 7636: the verifier is at least 43 characters.
	s.GreaterOrEqual(len(verifier), 43)
}

func (s *AuthFlowBehaviourSuite) TestPrepareSessionForAuthentication() {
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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	defer session.returnToPoolSafely()

	_ = session.SetAuthenticated(true)
	session.SetUserIdentifier("old@example.com")
	session.SetAccessToken("old-access-token-with-many-characters")
	session.SetRefreshToken("old-refresh-token-with-many-characters")
	session.SetIDToken("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.signature")

	csrfToken := "new-csrf-token"
	nonce := "new-nonce"
	codeVerifier := "new-code-verifier"
	incomingPath := "/original/path"

	s.tOidc.prepareSessionForAuthentication(session, csrfToken, nonce, codeVerifier, incomingPath)

	s.False(session.GetAuthenticated())
	s.Empty(session.GetUserIdentifier())

	s.Equal(csrfToken, session.GetCSRF())
	s.Equal(nonce, session.GetNonce())
	s.Equal(incomingPath, session.GetIncomingPath())
}

func (s *AuthFlowBehaviourSuite) TestPrepareSessionForAuthentication_WithPKCE() {
	s.tOidc.enablePKCE = true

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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	defer session.returnToPoolSafely()

	csrfToken := "csrf-token"
	nonce := "nonce-value"
	codeVerifier := "pkce-code-verifier-value"
	incomingPath := "/protected/resource"

	s.tOidc.prepareSessionForAuthentication(session, csrfToken, nonce, codeVerifier, incomingPath)

	s.Equal(codeVerifier, session.GetCodeVerifier())
}

func (s *AuthFlowBehaviourSuite) TestIsAjaxRequest() {
	testCases := []struct {
		headers    map[string]string
		name       string
		expectAjax bool
	}{
		{
			name:       "XMLHttpRequest header",
			headers:    map[string]string{"X-Requested-With": "XMLHttpRequest"},
			expectAjax: true,
		},
		{
			name:       "JSON content type",
			headers:    map[string]string{"Content-Type": "application/json"},
			expectAjax: true,
		},
		{
			name:       "JSON accept header",
			headers:    map[string]string{"Accept": "application/json"},
			expectAjax: true,
		},
		{
			name:       "HTML accept header",
			headers:    map[string]string{"Accept": "text/html"},
			expectAjax: false,
		},
		{
			name:       "No special headers",
			headers:    map[string]string{},
			expectAjax: false,
		},
		{
			name: "Mixed headers with JSON",
			headers: map[string]string{
				"Accept":       "application/json, text/plain",
				"Content-Type": "text/html",
			},
			expectAjax: true,
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
			for key, value := range tc.headers {
				req.Header.Set(key, value)
			}

			result := s.tOidc.isAjaxRequest(req)
			s.Equal(tc.expectAjax, result)
		})
	}
}

// TestIsNonNavigationRequest verifies browser sub-resource detection used to
// suppress OIDC redirects on parallel static-asset loads (issue #129).
func (s *AuthFlowBehaviourSuite) TestIsNonNavigationRequest() {
	testCases := []struct {
		headers             map[string]string
		name                string
		expectNonNavigation bool
	}{
		{
			name:                "Sec-Fetch-Mode navigate",
			headers:             map[string]string{"Sec-Fetch-Mode": "navigate"},
			expectNonNavigation: false,
		},
		{
			name:                "Sec-Fetch-Mode no-cors",
			headers:             map[string]string{"Sec-Fetch-Mode": "no-cors"},
			expectNonNavigation: true,
		},
		{
			name:                "Sec-Fetch-Mode cors",
			headers:             map[string]string{"Sec-Fetch-Mode": "cors"},
			expectNonNavigation: true,
		},
		{
			name:                "Sec-Fetch-Mode same-origin (fetch in page)",
			headers:             map[string]string{"Sec-Fetch-Mode": "same-origin"},
			expectNonNavigation: true,
		},
		{
			name:                "Accept text/html (fallback)",
			headers:             map[string]string{"Accept": "text/html,application/xhtml+xml"},
			expectNonNavigation: false,
		},
		{
			name:                "Accept image/png (fallback)",
			headers:             map[string]string{"Accept": "image/png,image/*;q=0.8"},
			expectNonNavigation: true,
		},
		{
			name:                "Accept application/javascript (fallback)",
			headers:             map[string]string{"Accept": "application/javascript"},
			expectNonNavigation: true,
		},
		{
			name:                "Accept */* treated as navigation",
			headers:             map[string]string{"Accept": "*/*"},
			expectNonNavigation: false,
		},
		{
			name:                "No Accept header assumed navigation",
			headers:             map[string]string{},
			expectNonNavigation: false,
		},
		{
			name: "Sec-Fetch-Mode beats Accept (navigate wins)",
			headers: map[string]string{
				"Sec-Fetch-Mode": "navigate",
				"Accept":         "application/javascript",
			},
			expectNonNavigation: false,
		},
		{
			name: "Sec-Fetch-Mode beats Accept (no-cors wins)",
			headers: map[string]string{
				"Sec-Fetch-Mode": "no-cors",
				"Accept":         "text/html",
			},
			expectNonNavigation: true,
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			req := httptest.NewRequest(http.MethodGet, "/_static/asset.js", nil)
			for key, value := range tc.headers {
				req.Header.Set(key, value)
			}

			result := s.tOidc.isNonNavigationRequest(req)
			s.Equal(tc.expectNonNavigation, result)
		})
	}
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_MissingState() {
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

	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code", nil)
	rw := httptest.NewRecorder()

	s.tOidc.handleCallback(rw, req, "https://example.com/callback")

	s.Equal(http.StatusBadRequest, rw.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_ProviderError() {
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

	req := httptest.NewRequest(http.MethodGet, "/callback?error=access_denied&error_description=User+denied+access", nil)
	rw := httptest.NewRecorder()

	s.tOidc.handleCallback(rw, req, "https://example.com/callback")

	s.Equal(http.StatusBadRequest, rw.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_MissingCSRF() {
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

	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state=some-state", nil)
	rw := httptest.NewRecorder()

	s.tOidc.handleCallback(rw, req, "https://example.com/callback")

	s.Equal(http.StatusBadRequest, rw.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_CSRFMismatch() {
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

	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state=wrong-state", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF("correct-csrf-token")
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state=wrong-state", nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	s.Equal(http.StatusBadRequest, rw2.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_MissingCode() {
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

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	s.Equal(http.StatusBadRequest, rw2.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_TokenExchangeFailure() {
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

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeErr: errors.New("token exchange failed"),
	}
	s.tOidc.tokenExchanger = mockExchanger

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce("test-nonce")
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	s.Equal(http.StatusInternalServerError, rw2.Code)

	mockExchanger.AssertExchangeCalled(s.T())
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_SuccessfulAuthentication() {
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
	s.tOidc.allowedUsers = nil

	nonce := "test-nonce-12345"
	idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJ0ZXN0QGV4YW1wbGUuY29tIiwibm9uY2UiOiJ0ZXN0LW5vbmNlLTEyMzQ1IiwiaWF0IjoxNTE2MjM5MDIyfQ.signature"

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  "access-token-value",
			RefreshToken: "refresh-token-value",
			IDToken:      idToken,
			ExpiresIn:    3600,
		},
	}
	s.tOidc.tokenExchanger = mockExchanger

	mockVerifier := &EnhancedMockTokenVerifier{
		Err: nil,
	}
	s.tOidc.tokenVerifier = mockVerifier

	s.tOidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
		return map[string]interface{}{
			"sub":   "1234567890",
			"email": "test@example.com",
			"nonce": nonce,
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

	s.Equal(http.StatusFound, rw2.Code)
	location := rw2.Header().Get("Location")
	s.Equal("/original/protected/path", location)

	mockExchanger.AssertExchangeCalled(s.T())
	mockVerifier.AssertVerifyTokenCalled(s.T())
}

// A successful login records the access token's expiry from the token response's expires_in.
func (s *AuthFlowBehaviourSuite) TestHandleCallback_RecordsAccessTokenExpiry() {
	sessionManager, err := NewSessionManager("test-encryption-key-32-bytes-long!!", false, "", "", 0, s.logger)
	s.Require().NoError(err)
	defer sessionManager.Shutdown()

	s.tOidc.sessionManager = sessionManager
	s.tOidc.allowedUsers = nil

	nonce := "test-nonce-12345"
	idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJ0ZXN0QGV4YW1wbGUuY29tIiwibm9uY2UiOiJ0ZXN0LW5vbmNlLTEyMzQ1IiwiaWF0IjoxNTE2MjM5MDIyfQ.signature"
	const opaqueAccessToken = "opaque-access-token-0123456789abcdef"
	s.tOidc.tokenExchanger = &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  opaqueAccessToken, // opaque: only expires_in can say when it expires
			RefreshToken: "refresh-token-value-0123456789abcdef",
			IDToken:      idToken,
			ExpiresIn:    1800,
		},
	}
	s.tOidc.tokenVerifier = &EnhancedMockTokenVerifier{}
	s.tOidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
		return map[string]interface{}{"sub": "1234567890", "email": "test@example.com", "nonce": nonce}, nil
	}

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()
	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce(nonce)
	s.Require().NoError(session.Save(req, rw))
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()
	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")
	s.Require().Equal(http.StatusFound, rw2.Code)

	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range rw2.Result().Cookies() {
		req3.AddCookie(cookie)
	}
	loaded, err := sessionManager.GetSession(req3)
	s.Require().NoError(err)
	s.Equal(opaqueAccessToken, loaded.GetAccessToken())
	s.InDelta(time.Now().Add(30*time.Minute).Unix(), loaded.GetAccessTokenExpiresAt(), 5)
}

func (s *AuthFlowBehaviourSuite) TestHandleExpiredToken() {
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
	s.tOidc.issuerURL = "https://auth.example.com"
	s.tOidc.clientID = "test-client-id"
	s.tOidc.scopes = []string{"openid", "email"}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	_ = session.SetAuthenticated(true)
	session.SetUserIdentifier("test@example.com")
	session.SetIDToken("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.signature")
	session.mainSession.Values["redirect_count"] = 3

	s.tOidc.handleExpiredToken(rw, req, session, "https://example.com/callback")

	s.False(session.GetAuthenticated())
	s.Empty(session.GetUserIdentifier())
	s.Empty(session.GetIDToken())

	// handleExpiredToken resets the redirect count and defaultInitiateAuthentication increments it
	// once.
	s.Equal(1, session.GetRedirectCount())

	s.Equal(http.StatusFound, rw.Code)

	session.returnToPoolSafely()
}

func (s *AuthFlowBehaviourSuite) TestIsRefreshTokenExpired() {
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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	defer session.returnToPoolSafely()

	// maxRefreshTokenAge is unset here, so isRefreshTokenExpired returns false.
	result := s.tOidc.isRefreshTokenExpired(session)
	s.False(result)
}

func (s *AuthFlowBehaviourSuite) TestBuildAuthURL() {
	s.tOidc.issuerURL = "https://auth.example.com"
	s.tOidc.clientID = "test-client-id"
	s.tOidc.scopes = []string{"openid", "email", "profile"}
	redirectURL := "https://myapp.com/callback"
	csrfToken := "csrf-token-value"
	nonce := "nonce-value"
	codeChallenge := ""

	authURL := s.tOidc.buildAuthURL(redirectURL, csrfToken, nonce, codeChallenge)

	parsedURL, err := url.Parse(authURL)
	s.Require().NoError(err)

	s.Equal("https", parsedURL.Scheme)
	s.Equal("auth.example.com", parsedURL.Host)
	s.Equal("/authorize", parsedURL.Path)

	queryParams := parsedURL.Query()
	s.Equal("test-client-id", queryParams.Get("client_id"))
	s.Equal("code", queryParams.Get("response_type"))
	s.Equal(redirectURL, queryParams.Get("redirect_uri"))
	// offline_access and other scopes may be appended.
	scopeValue := queryParams.Get("scope")
	s.Contains(scopeValue, "openid")
	s.Contains(scopeValue, "email")
	s.Contains(scopeValue, "profile")
	s.Equal(csrfToken, queryParams.Get("state"))
	s.Equal(nonce, queryParams.Get("nonce"))
}

func (s *AuthFlowBehaviourSuite) TestBuildAuthURL_WithPKCE() {
	s.tOidc.issuerURL = "https://auth.example.com"
	s.tOidc.clientID = "test-client-id"
	s.tOidc.scopes = []string{"openid", "email"}
	s.tOidc.enablePKCE = true

	redirectURL := "https://myapp.com/callback"
	csrfToken := "csrf-token-value"
	nonce := "nonce-value"
	codeChallenge := "generated-code-challenge"

	authURL := s.tOidc.buildAuthURL(redirectURL, csrfToken, nonce, codeChallenge)

	parsedURL, err := url.Parse(authURL)
	s.Require().NoError(err)

	queryParams := parsedURL.Query()
	s.Equal(codeChallenge, queryParams.Get("code_challenge"))
	s.Equal("S256", queryParams.Get("code_challenge_method"))
}

func (s *AuthFlowBehaviourSuite) TestDefaultInitiateAuthentication_Success() {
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
	s.tOidc.issuerURL = "https://auth.example.com"
	s.tOidc.clientID = "test-client-id"
	s.tOidc.scopes = []string{"openid", "email"}

	req := httptest.NewRequest(http.MethodGet, "/protected/resource?query=value", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)

	s.tOidc.defaultInitiateAuthentication(rw, req, session, "https://myapp.com/callback")

	s.Equal(http.StatusFound, rw.Code)

	location := rw.Header().Get("Location")
	s.Contains(location, "https://auth.example.com/authorize")
	s.Contains(location, "client_id=test-client-id")

	session.returnToPoolSafely()
}

func (s *AuthFlowBehaviourSuite) TestDefaultInitiateAuthentication_RedirectLimitExceeded() {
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

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.mainSession.Values["redirect_count"] = 10

	s.tOidc.defaultInitiateAuthentication(rw, req, session, "https://myapp.com/callback")

	s.Equal(http.StatusLoopDetected, rw.Code)

	session.returnToPoolSafely()
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_NonceMismatch() {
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

	idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJ0ZXN0QGV4YW1wbGUuY29tIiwibm9uY2UiOiJ3cm9uZy1ub25jZSIsImlhdCI6MTUxNjIzOTAyMn0.signature"

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  "access-token-value",
			RefreshToken: "refresh-token-value",
			IDToken:      idToken,
			ExpiresIn:    3600,
		},
	}
	s.tOidc.tokenExchanger = mockExchanger

	mockVerifier := &EnhancedMockTokenVerifier{
		Err: nil,
	}
	s.tOidc.tokenVerifier = mockVerifier

	s.tOidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
		return map[string]interface{}{
			"sub":   "1234567890",
			"email": "test@example.com",
			"nonce": "wrong-nonce",
		}, nil
	}

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce("correct-nonce")
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	// A nonce mismatch is a client-side integrity failure, like a state or CSRF mismatch: 400, not
	// 500.
	s.Equal(http.StatusBadRequest, rw2.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_UserNotAuthorized() {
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
	s.tOidc.allowedUsers = map[string]struct{}{"allowed@example.com": {}}

	nonce := "test-nonce-12345"
	idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJ1bmF1dGhvcml6ZWRAZXhhbXBsZS5jb20iLCJub25jZSI6InRlc3Qtbm9uY2UtMTIzNDUiLCJpYXQiOjE1MTYyMzkwMjJ9.signature"

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  "access-token-value",
			RefreshToken: "refresh-token-value",
			IDToken:      idToken,
			ExpiresIn:    3600,
		},
	}
	s.tOidc.tokenExchanger = mockExchanger

	mockVerifier := &EnhancedMockTokenVerifier{
		Err: nil,
	}
	s.tOidc.tokenVerifier = mockVerifier

	s.tOidc.extractClaimsFunc = func(token string) (map[string]interface{}, error) {
		return map[string]interface{}{
			"sub":   "1234567890",
			"email": "unauthorized@example.com",
			"nonce": nonce,
		}, nil
	}

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce(nonce)
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	s.Equal(http.StatusForbidden, rw2.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_TokenVerificationFailure() {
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

	idToken := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJ0ZXN0QGV4YW1wbGUuY29tIiwibm9uY2UiOiJ0ZXN0LW5vbmNlIiwiaWF0IjoxNTE2MjM5MDIyfQ.signature"

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeResponse: &TokenResponse{
			AccessToken:  "access-token-value",
			RefreshToken: "refresh-token-value",
			IDToken:      idToken,
			ExpiresIn:    3600,
		},
	}
	s.tOidc.tokenExchanger = mockExchanger

	mockVerifier := &EnhancedMockTokenVerifier{
		Err: errors.New("token signature verification failed"),
	}
	s.tOidc.tokenVerifier = mockVerifier

	csrfToken := "valid-csrf-token"
	req := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce("test-nonce")
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code=auth-code&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, "https://example.com/callback")

	s.Equal(http.StatusInternalServerError, rw2.Code)
}

func (s *AuthFlowBehaviourSuite) TestHandleCallback_WithExchangerCallTracking() {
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

	mockExchanger := &EnhancedMockTokenExchanger{
		ExchangeErr: errors.New("token exchange failed"),
	}
	s.tOidc.tokenExchanger = mockExchanger

	csrfToken := "valid-csrf-token"
	authCode := "test-auth-code"
	redirectURL := "https://example.com/callback"

	req := httptest.NewRequest(http.MethodGet, "/callback?code="+authCode+"&state="+csrfToken, nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	s.Require().NoError(err)
	session.SetCSRF(csrfToken)
	session.SetNonce("test-nonce")
	session.SetCodeVerifier("test-code-verifier")
	err = session.Save(req, rw)
	s.Require().NoError(err)
	session.returnToPoolSafely()

	req2 := httptest.NewRequest(http.MethodGet, "/callback?code="+authCode+"&state="+csrfToken, nil)
	for _, cookie := range rw.Result().Cookies() {
		req2.AddCookie(cookie)
	}
	rw2 := httptest.NewRecorder()

	s.tOidc.handleCallback(rw2, req2, redirectURL)

	mockExchanger.AssertExchangeCalled(s.T())
	mockExchanger.AssertExchangeCalledWith(s.T(), "authorization_code")
	s.Equal(1, mockExchanger.GetExchangeCallCount())

	lastCall := mockExchanger.LastExchangeCall()
	s.NotNil(lastCall)
	s.Equal("authorization_code", lastCall.GrantType)
	s.Equal(authCode, lastCall.CodeOrToken)
	s.Equal(redirectURL, lastCall.RedirectURL)
	s.Equal("test-code-verifier", lastCall.CodeVerifier)
}

func TestAuthFlowBehaviourSuite(t *testing.T) {
	suite.Run(t, new(AuthFlowBehaviourSuite))
}
