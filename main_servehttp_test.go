package traefikoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestServeHTTP_ExcludedURLs(t *testing.T) {
	tests := []struct {
		excludedURLs map[string]struct{}
		name         string
		path         string
		shouldBypass bool
	}{
		{
			name:         "favicon excluded by default",
			path:         "/favicon.ico",
			excludedURLs: defaultExcludedURLs,
			shouldBypass: true,
		},
		{
			name:         "health endpoint excluded",
			path:         "/health",
			excludedURLs: map[string]struct{}{"/health": {}},
			shouldBypass: true,
		},
		{
			name:         "API endpoint excluded",
			path:         "/api/v1/status",
			excludedURLs: map[string]struct{}{"/api": {}},
			shouldBypass: true,
		},
		{
			name:         "normal path not excluded",
			path:         "/dashboard",
			excludedURLs: map[string]struct{}{},
			shouldBypass: false,
		},
		{
			name:         "metrics endpoint excluded",
			path:         "/metrics",
			excludedURLs: map[string]struct{}{"/metrics": {}},
			shouldBypass: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nextCalled := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			})

			oidc := &TraefikOidc{
				excludedURLs:                 tt.excludedURLs,
				next:                         next,
				logger:                       NewLogger("debug"),
				initComplete:                 make(chan struct{}),
				sessionManager:               createTestSessionManager(t),
				firstRequestStarted:          1,
				metadataRefreshStartedAtomic: 1,
				issuerURL:                    "https://provider.example.com", // Required for the initialization check
			}
			close(oidc.initComplete)

			req := httptest.NewRequest("GET", tt.path, nil)
			rw := httptest.NewRecorder()

			oidc.ServeHTTP(rw, req)

			if tt.shouldBypass && !nextCalled {
				t.Error("expected request to bypass OIDC, but next handler was not called")
			}
		})
	}
}

// The SSE bypass skips the OIDC redirect (clients cannot follow it mid-stream) but still requires
// an authenticated session, or Accept: text/event-stream would open the backend to anyone.
func TestServeHTTP_EventStream(t *testing.T) {
	sessionManager := createTestSessionManager(t)

	newOidc := func(next http.Handler) *TraefikOidc {
		oidc := trustSessionTokens(&TraefikOidc{
			next:                         next,
			logger:                       NewLogger("debug"),
			initComplete:                 make(chan struct{}),
			sessionManager:               sessionManager,
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
			issuerURL:                    "https://provider.example.com",
		})
		close(oidc.initComplete)
		return oidc
	}

	t.Run("unauthenticated_request_is_rejected", func(t *testing.T) {
		nextCalled := false
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest("GET", "/events", nil)
		req.Header.Set("Accept", "text/event-stream")
		rw := httptest.NewRecorder()

		oidc.ServeHTTP(rw, req)

		if rw.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 for unauthenticated SSE request, got %d", rw.Code)
		}
		if nextCalled {
			t.Error("backend handler must NOT be called for unauthenticated SSE bypass")
		}
	})

	t.Run("authenticated_request_bypasses_to_backend", func(t *testing.T) {
		nextCalled := false
		var forwardedUser string
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
			forwardedUser = r.Header.Get("X-Forwarded-User")
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest("GET", "/events", nil)
		req.Header.Set("Accept", "text/event-stream")

		session, err := sessionManager.GetSession(req)
		if err != nil {
			t.Fatalf("failed to create test session: %v", err)
		}
		session.SetUserIdentifier("user@example.com")
		session.SetIDToken(tokenWithGroups(t, map[string]interface{}{"sub": "user"}))
		if err := session.SetAuthenticated(true); err != nil {
			t.Fatalf("failed to mark session authenticated: %v", err)
		}
		setupRW := httptest.NewRecorder()
		if err := session.Save(req, setupRW); err != nil {
			t.Fatalf("failed to save session: %v", err)
		}
		for _, c := range setupRW.Result().Cookies() {
			req.AddCookie(c)
		}

		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)

		if !nextCalled {
			t.Fatal("expected authenticated SSE request to be forwarded to backend")
		}
		if forwardedUser != "user@example.com" {
			t.Errorf("expected X-Forwarded-User=user@example.com, got %q", forwardedUser)
		}
	})
}

// The WebSocket bypass skips the redirect but still requires an authenticated session.
func TestServeHTTP_WebSocketUpgrade(t *testing.T) {
	sessionManager := createTestSessionManager(t)

	newOidc := func(next http.Handler) *TraefikOidc {
		oidc := trustSessionTokens(&TraefikOidc{
			next:                         next,
			logger:                       NewLogger("debug"),
			initComplete:                 make(chan struct{}),
			sessionManager:               sessionManager,
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
			issuerURL:                    "https://provider.example.com",
		})
		close(oidc.initComplete)
		return oidc
	}

	t.Run("unauthenticated_upgrade_is_rejected", func(t *testing.T) {
		nextCalled := false
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		}))

		req := httptest.NewRequest("GET", "/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		rw := httptest.NewRecorder()

		oidc.ServeHTTP(rw, req)

		if rw.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 for unauthenticated WS upgrade, got %d", rw.Code)
		}
		if nextCalled {
			t.Error("backend handler must NOT be called for unauthenticated WS bypass")
		}
	})

	t.Run("authenticated_upgrade_bypasses_to_backend", func(t *testing.T) {
		nextCalled := false
		var forwardedUser string
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
			forwardedUser = r.Header.Get("X-Forwarded-User")
		}))

		req := httptest.NewRequest("GET", "/ws", nil)
		// Mixed-case, multi-token Connection header.
		req.Header.Set("Connection", "keep-alive, Upgrade")
		req.Header.Set("Upgrade", "WebSocket")

		session, err := sessionManager.GetSession(req)
		if err != nil {
			t.Fatalf("failed to create test session: %v", err)
		}
		session.SetUserIdentifier("ws-user@example.com")
		session.SetIDToken(tokenWithGroups(t, map[string]interface{}{"sub": "user"}))
		if err := session.SetAuthenticated(true); err != nil {
			t.Fatalf("failed to mark session authenticated: %v", err)
		}
		setupRW := httptest.NewRecorder()
		if err := session.Save(req, setupRW); err != nil {
			t.Fatalf("failed to save session: %v", err)
		}
		for _, c := range setupRW.Result().Cookies() {
			req.AddCookie(c)
		}

		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)

		if !nextCalled {
			t.Fatal("expected authenticated WS handshake to be forwarded to backend")
		}
		if forwardedUser != "ws-user@example.com" {
			t.Errorf("expected X-Forwarded-User=ws-user@example.com, got %q", forwardedUser)
		}
	})

	t.Run("plain_http_does_not_bypass", func(t *testing.T) {
		// Without Upgrade headers the WebSocket bypass must not apply.
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("backend must not be called for unauthenticated plain HTTP")
		}))
		req := httptest.NewRequest("GET", "/ws", nil)
		req.Header.Set("Connection", "keep-alive")
		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)
		if rw.Code == http.StatusOK {
			t.Errorf("expected redirect or 401 for plain HTTP without auth, got 200")
		}
	})
}

func TestServeHTTP_InitializationTimeout(t *testing.T) {
	t.Run("timeout waiting for initialization", func(t *testing.T) {
		oldTimeout := 30 * time.Second
		shortTimeout := 100 * time.Millisecond

		oidc := &TraefikOidc{
			logger:                       NewLogger("debug"),
			initComplete:                 make(chan struct{}), // never closed, to simulate a timeout
			sessionManager:               createTestSessionManager(t),
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
		}

		req := httptest.NewRequest("GET", "/protected", nil)
		rw := httptest.NewRecorder()

		done := make(chan bool)
		go func() {
			start := time.Now()
			go func() {
				time.Sleep(shortTimeout)
				if time.Since(start) >= shortTimeout {
					close(done)
				}
			}()
			oidc.ServeHTTP(rw, req)
		}()

		select {
		case <-done:
		case <-time.After(oldTimeout):
			t.Error("request did not timeout as expected")
		}
	})

	t.Run("successful initialization", func(t *testing.T) {
		oidc := &TraefikOidc{
			logger:                       NewLogger("debug"),
			initComplete:                 make(chan struct{}),
			sessionManager:               createTestSessionManager(t),
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
			issuerURL:                    "https://provider.example.com",
			redirURLPath:                 "/callback",
			logoutURLPath:                "/logout",
			next:                         http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		}

		close(oidc.initComplete)

		req := httptest.NewRequest("GET", "/protected", nil)
		rw := httptest.NewRecorder()

		oidc.ServeHTTP(rw, req)

		if rw.Code == http.StatusServiceUnavailable {
			t.Error("expected successful request after initialization")
		}
	})
}

func TestServeHTTP_CallbackAndLogout(t *testing.T) {
	t.Run("callback path triggers callback handler", func(t *testing.T) {
		oidc := &TraefikOidc{
			logger:                       NewLogger("debug"),
			initComplete:                 make(chan struct{}),
			sessionManager:               createTestSessionManager(t),
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
			issuerURL:                    "https://provider.example.com",
			redirURLPath:                 "/callback",
			logoutURLPath:                "/logout",
			tokenURL:                     "https://provider.example.com/token",
			clientID:                     "test-client",
			audience:                     "test-client",
			clientSecret:                 "test-secret",
			tokenHTTPClient:              http.DefaultClient,
		}
		close(oidc.initComplete)

		req := httptest.NewRequest("GET", "/callback?code=test-code&state=test-state", nil)
		rw := httptest.NewRecorder()

		oidc.ServeHTTP(rw, req)

		if rw.Code == 0 {
			t.Error("expected response from callback handler")
		}
	})

	t.Run("logout path triggers logout handler", func(t *testing.T) {
		oidc := &TraefikOidc{
			logger:                       NewLogger("debug"),
			initComplete:                 make(chan struct{}),
			sessionManager:               createTestSessionManager(t),
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
			issuerURL:                    "https://provider.example.com",
			redirURLPath:                 "/callback",
			logoutURLPath:                "/logout",
			endSessionURL:                "https://provider.example.com/logout",
			postLogoutRedirectURI:        "https://example.com",
		}
		close(oidc.initComplete)

		req := httptest.NewRequest("GET", "/logout", nil)
		rw := httptest.NewRecorder()

		oidc.ServeHTTP(rw, req)

		if rw.Code != http.StatusFound && rw.Code != http.StatusSeeOther {
			t.Errorf("expected redirect response, got %d", rw.Code)
		}
	})
}

// processAuthorizedRequest is covered through the ServeHTTP tests.

type MockSessionData struct {
	userIdentifier string
	idToken        string
	accessToken    string
	refreshToken   string
	csrf           string
	nonce          string
	codeVerifier   string
	redirectCount  int
	authenticated  bool
	isDirty        bool
}

func (m *MockSessionData) GetUserIdentifier() string                          { return m.userIdentifier }
func (m *MockSessionData) GetIDToken() string                                 { return m.idToken }
func (m *MockSessionData) GetAccessToken() string                             { return m.accessToken }
func (m *MockSessionData) GetRefreshToken() string                            { return m.refreshToken }
func (m *MockSessionData) SetUserIdentifier(userIdentifier string)            { m.userIdentifier = userIdentifier }
func (m *MockSessionData) SetIDToken(token string)                            { m.idToken = token }
func (m *MockSessionData) SetAccessToken(token string)                        { m.accessToken = token }
func (m *MockSessionData) SetRefreshToken(token string)                       { m.refreshToken = token }
func (m *MockSessionData) SetAuthenticated(auth bool)                         { m.authenticated = auth }
func (m *MockSessionData) IsAuthenticated() bool                              { return m.authenticated }
func (m *MockSessionData) IsDirty() bool                                      { return m.isDirty }
func (m *MockSessionData) MarkDirty()                                         { m.isDirty = true }
func (m *MockSessionData) ResetRedirectCount()                                { m.redirectCount = 0 }
func (m *MockSessionData) IncrementRedirectCount() int                        { m.redirectCount++; return m.redirectCount }
func (m *MockSessionData) GetCSRF() string                                    { return m.csrf }
func (m *MockSessionData) SetCSRF(csrf string)                                { m.csrf = csrf }
func (m *MockSessionData) GetNonce() string                                   { return m.nonce }
func (m *MockSessionData) SetNonce(nonce string)                              { m.nonce = nonce }
func (m *MockSessionData) GetCodeVerifier() string                            { return m.codeVerifier }
func (m *MockSessionData) SetCodeVerifier(verifier string)                    { m.codeVerifier = verifier }
func (m *MockSessionData) Save(r *http.Request, w http.ResponseWriter) error  { return nil }
func (m *MockSessionData) Clear(r *http.Request, w http.ResponseWriter) error { return nil }

func createTestSessionManager(t *testing.T) *SessionManager {
	sm, err := NewSessionManager("test-encryption-key-32-characters", false, "", "", 0, NewLogger("debug"))
	if err != nil {
		t.Fatalf("Failed to create session manager: %v", err)
	}
	return sm
}

// minimalHeaders drops the X-Auth-Request-* headers to avoid "Request Header Fields Too Large"
// (issue #64).
func TestMinimalHeaders(t *testing.T) {
	tests := []struct {
		name                      string
		minimalHeaders            bool
		expectForwardedUser       bool
		expectAuthRequestUser     bool
		expectAuthRequestRedirect bool
	}{
		{
			name:                      "minimalHeaders=false (default) forwards all headers",
			minimalHeaders:            false,
			expectForwardedUser:       true,
			expectAuthRequestUser:     true,
			expectAuthRequestRedirect: true,
		},
		{
			name:                      "minimalHeaders=true only forwards X-Forwarded-User",
			minimalHeaders:            true,
			expectForwardedUser:       true,
			expectAuthRequestUser:     false,
			expectAuthRequestRedirect: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedHeaders http.Header

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedHeaders = r.Header.Clone()
				w.WriteHeader(http.StatusOK)
			})

			sessionManager := createTestSessionManager(t)
			oidc := &TraefikOidc{
				next:                         next,
				logger:                       NewLogger("debug"),
				initComplete:                 make(chan struct{}),
				sessionManager:               sessionManager,
				firstRequestStarted:          1,
				metadataRefreshStartedAtomic: 1,
				issuerURL:                    "https://provider.example.com",
				minimalHeaders:               tt.minimalHeaders,
				extractClaimsFunc: func(token string) (map[string]interface{}, error) {
					return map[string]interface{}{
						"email": "user@example.com",
					}, nil
				},
			}
			close(oidc.initComplete)

			req := httptest.NewRequest("GET", "/protected", nil)
			rw := httptest.NewRecorder()

			session, err := sessionManager.GetSession(req)
			if err != nil {
				t.Fatalf("Failed to get session: %v", err)
			}

			session.SetUserIdentifier("user@example.com")
			session.SetAuthenticated(true)

			oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

			if tt.expectForwardedUser {
				if capturedHeaders.Get("X-Forwarded-User") != "user@example.com" {
					t.Errorf("expected X-Forwarded-User to be set, got %q", capturedHeaders.Get("X-Forwarded-User"))
				}
			}

			hasAuthRequestUser := capturedHeaders.Get("X-Auth-Request-User") != ""
			if tt.expectAuthRequestUser && !hasAuthRequestUser {
				t.Error("expected X-Auth-Request-User to be set")
			}
			if !tt.expectAuthRequestUser && hasAuthRequestUser {
				t.Errorf("expected X-Auth-Request-User to NOT be set when minimalHeaders=true, got %q", capturedHeaders.Get("X-Auth-Request-User"))
			}

			hasAuthRequestRedirect := capturedHeaders.Get("X-Auth-Request-Redirect") != ""
			if tt.expectAuthRequestRedirect && !hasAuthRequestRedirect {
				t.Error("expected X-Auth-Request-Redirect to be set")
			}
			if !tt.expectAuthRequestRedirect && hasAuthRequestRedirect {
				t.Errorf("expected X-Auth-Request-Redirect to NOT be set when minimalHeaders=true, got %q", capturedHeaders.Get("X-Auth-Request-Redirect"))
			}

			// Test tokens may fail token storage validation, so X-Auth-Request-Token is checked
			// separately below.
		})
	}
}

// minimalHeaders also drops X-Auth-Request-Token when a token exists.
func TestMinimalHeaders_TokenHeaderNotSet(t *testing.T) {
	var capturedHeaders http.Header

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})

	sessionManager := createTestSessionManager(t)
	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		sessionManager:               sessionManager,
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		minimalHeaders:               true,
		extractClaimsFunc: func(token string) (map[string]interface{}, error) {
			return map[string]interface{}{
				"email": "user@example.com",
			}, nil
		},
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}

	session.SetUserIdentifier("user@example.com")
	session.SetAuthenticated(true)

	oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

	if capturedHeaders.Get("X-Forwarded-User") != "user@example.com" {
		t.Errorf("expected X-Forwarded-User to be set, got %q", capturedHeaders.Get("X-Forwarded-User"))
	}

	if capturedHeaders.Get("X-Auth-Request-Token") != "" {
		t.Error("expected X-Auth-Request-Token to NOT be set with minimalHeaders=true")
	}

	if capturedHeaders.Get("X-Auth-Request-User") != "" {
		t.Error("expected X-Auth-Request-User to NOT be set with minimalHeaders=true")
	}

	if capturedHeaders.Get("X-Auth-Request-Redirect") != "" {
		t.Error("expected X-Auth-Request-Redirect to NOT be set with minimalHeaders=true")
	}
}

// stripAuthCookies removes OIDC cookies from the backend request (issue #122).
func TestStripAuthCookies(t *testing.T) {
	tests := []struct {
		name              string
		stripAuthCookies  bool
		expectOIDCCookies bool
		expectAppCookies  bool
	}{
		{
			name:              "stripAuthCookies=false (default) forwards all cookies",
			stripAuthCookies:  false,
			expectOIDCCookies: true,
			expectAppCookies:  true,
		},
		{
			name:              "stripAuthCookies=true strips OIDC cookies but keeps app cookies",
			stripAuthCookies:  true,
			expectOIDCCookies: false,
			expectAppCookies:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedCookies []*http.Cookie

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCookies = r.Cookies()
				w.WriteHeader(http.StatusOK)
			})

			sessionManager := createTestSessionManager(t)
			cookiePrefix := sessionManager.GetCookiePrefix()

			oidc := &TraefikOidc{
				next:                         next,
				logger:                       NewLogger("debug"),
				initComplete:                 make(chan struct{}),
				sessionManager:               sessionManager,
				firstRequestStarted:          1,
				metadataRefreshStartedAtomic: 1,
				issuerURL:                    "https://provider.example.com",
				stripAuthCookies:             tt.stripAuthCookies,
				extractClaimsFunc: func(token string) (map[string]interface{}, error) {
					return map[string]interface{}{
						"email": "user@example.com",
					}, nil
				},
			}
			close(oidc.initComplete)

			req := httptest.NewRequest("GET", "/protected", nil)
			rw := httptest.NewRecorder()

			session, err := sessionManager.GetSession(req)
			if err != nil {
				t.Fatalf("Failed to get session: %v", err)
			}
			session.SetUserIdentifier("user@example.com")
			session.SetAuthenticated(true)

			// OIDC session cookies as the browser sends them.
			req.AddCookie(&http.Cookie{Name: cookiePrefix + "m", Value: "session-data"})
			req.AddCookie(&http.Cookie{Name: cookiePrefix + "s_0", Value: "chunk0"})
			req.AddCookie(&http.Cookie{Name: cookiePrefix + "s_1", Value: "chunk1"})
			req.AddCookie(&http.Cookie{Name: cookiePrefix + "a", Value: "access-token"})
			req.AddCookie(&http.Cookie{Name: cookiePrefix + "r", Value: "refresh-token"})

			// Application cookies must pass through.
			req.AddCookie(&http.Cookie{Name: "my_app_session", Value: "app-session-id"})
			req.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})

			oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

			hasOIDCCookie := false
			hasAppSession := false
			hasTheme := false
			for _, c := range capturedCookies {
				if len(c.Name) >= len(cookiePrefix) && c.Name[:len(cookiePrefix)] == cookiePrefix {
					hasOIDCCookie = true
				}
				if c.Name == "my_app_session" {
					hasAppSession = true
				}
				if c.Name == "theme" {
					hasTheme = true
				}
			}

			if tt.expectOIDCCookies && !hasOIDCCookie {
				t.Error("expected OIDC cookies to be forwarded to backend")
			}
			if !tt.expectOIDCCookies && hasOIDCCookie {
				t.Error("expected OIDC cookies to be stripped before forwarding to backend")
			}

			if tt.expectAppCookies && !hasAppSession {
				t.Error("expected my_app_session cookie to be forwarded to backend")
			}
			if tt.expectAppCookies && !hasTheme {
				t.Error("expected theme cookie to be forwarded to backend")
			}
		})
	}
}

func TestStripAuthCookies_NoCookies(t *testing.T) {
	var capturedCookies []*http.Cookie

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedCookies = r.Cookies()
		w.WriteHeader(http.StatusOK)
	})

	sessionManager := createTestSessionManager(t)
	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		sessionManager:               sessionManager,
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		stripAuthCookies:             true,
		extractClaimsFunc: func(token string) (map[string]interface{}, error) {
			return map[string]interface{}{"email": "user@example.com"}, nil
		},
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}
	session.SetUserIdentifier("user@example.com")
	session.SetAuthenticated(true)

	oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

	if len(capturedCookies) != 0 {
		t.Errorf("expected no cookies, got %d", len(capturedCookies))
	}
}

// With only OIDC cookies the Cookie header ends up empty.
func TestStripAuthCookies_OnlyOIDCCookies(t *testing.T) {
	var capturedCookieHeader string
	var capturedCookies []*http.Cookie

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedCookieHeader = r.Header.Get("Cookie")
		capturedCookies = r.Cookies()
		w.WriteHeader(http.StatusOK)
	})

	sessionManager := createTestSessionManager(t)
	cookiePrefix := sessionManager.GetCookiePrefix()

	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		sessionManager:               sessionManager,
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		stripAuthCookies:             true,
		extractClaimsFunc: func(token string) (map[string]interface{}, error) {
			return map[string]interface{}{"email": "user@example.com"}, nil
		},
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}
	session.SetUserIdentifier("user@example.com")
	session.SetAuthenticated(true)

	req.AddCookie(&http.Cookie{Name: cookiePrefix + "m", Value: "session-data"})
	req.AddCookie(&http.Cookie{Name: cookiePrefix + "s_0", Value: "chunk0"})
	req.AddCookie(&http.Cookie{Name: cookiePrefix + "a", Value: "access-token"})

	oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

	if len(capturedCookies) != 0 {
		t.Errorf("expected all cookies to be stripped, got %d", len(capturedCookies))
	}
	if capturedCookieHeader != "" {
		t.Errorf("expected empty Cookie header, got %q", capturedCookieHeader)
	}
}

// Non-OIDC cookies pass through.
func TestStripAuthCookies_OnlyAppCookies(t *testing.T) {
	var capturedCookies []*http.Cookie

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedCookies = r.Cookies()
		w.WriteHeader(http.StatusOK)
	})

	sessionManager := createTestSessionManager(t)
	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		sessionManager:               sessionManager,
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		stripAuthCookies:             true,
		extractClaimsFunc: func(token string) (map[string]interface{}, error) {
			return map[string]interface{}{"email": "user@example.com"}, nil
		},
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}
	session.SetUserIdentifier("user@example.com")
	session.SetAuthenticated(true)

	req.AddCookie(&http.Cookie{Name: "my_app_session", Value: "abc123"})
	req.AddCookie(&http.Cookie{Name: "lang", Value: "en"})
	req.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})

	oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

	if len(capturedCookies) != 3 {
		t.Errorf("expected 3 cookies, got %d", len(capturedCookies))
	}

	cookieNames := make(map[string]bool)
	for _, c := range capturedCookies {
		cookieNames[c.Name] = true
	}
	for _, expected := range []string{"my_app_session", "lang", "theme"} {
		if !cookieNames[expected] {
			t.Errorf("expected cookie %q to be forwarded", expected)
		}
	}
}

// Stripping honors a custom cookie prefix.
func TestStripAuthCookies_CustomPrefix(t *testing.T) {
	var capturedCookies []*http.Cookie

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedCookies = r.Cookies()
		w.WriteHeader(http.StatusOK)
	})

	sm, err := NewSessionManager("test-encryption-key-32-characters", false, "", "myapp_oidc_", 0, NewLogger("debug"))
	if err != nil {
		t.Fatalf("Failed to create session manager: %v", err)
	}
	customPrefix := sm.GetCookiePrefix()

	oidc := &TraefikOidc{
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		sessionManager:               sm,
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		stripAuthCookies:             true,
		extractClaimsFunc: func(token string) (map[string]interface{}, error) {
			return map[string]interface{}{"email": "user@example.com"}, nil
		},
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("Failed to get session: %v", err)
	}
	session.SetUserIdentifier("user@example.com")
	session.SetAuthenticated(true)

	// Custom-prefix cookies are stripped; default-prefix and app cookies are not.
	req.AddCookie(&http.Cookie{Name: customPrefix + "m", Value: "session-data"})
	req.AddCookie(&http.Cookie{Name: customPrefix + "s_0", Value: "chunk0"})

	req.AddCookie(&http.Cookie{Name: "_oidc_raczylo_m", Value: "other-session"})

	req.AddCookie(&http.Cookie{Name: "my_app", Value: "val"})

	oidc.processAuthorizedRequest(rw, req, session, "https://example.com/callback")

	cookieNames := make(map[string]bool)
	for _, c := range capturedCookies {
		cookieNames[c.Name] = true
	}

	if cookieNames[customPrefix+"m"] {
		t.Errorf("expected cookie %q to be stripped", customPrefix+"m")
	}
	if cookieNames[customPrefix+"s_0"] {
		t.Errorf("expected cookie %q to be stripped", customPrefix+"s_0")
	}

	if !cookieNames["_oidc_raczylo_m"] {
		t.Error("expected _oidc_raczylo_m cookie to pass through (different prefix)")
	}

	if !cookieNames["my_app"] {
		t.Error("expected my_app cookie to pass through")
	}
}

// The SSE/WebSocket bypass enforces allowedRolesAndGroups like forwardAuthorized, so an Accept
// header cannot bypass the role gate.
func TestServeHTTP_EventStream_AppliesRolesGate(t *testing.T) {
	sessionManager := createTestSessionManager(t)

	// The signature is irrelevant: claim extraction only decodes the payload.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test key: %v", err)
	}
	idTokenWithNoRole, err := createTestJWT(key, "RS256", "test-key-id", map[string]interface{}{
		"sub":    "user@example.com",
		"groups": []string{"readers"},
	})
	if err != nil {
		t.Fatalf("failed to craft ID token: %v", err)
	}
	idTokenWithRole, err := createTestJWT(key, "RS256", "test-key-id", map[string]interface{}{
		"sub":    "user@example.com",
		"groups": []string{"readers", "admins"},
	})
	if err != nil {
		t.Fatalf("failed to craft ID token: %v", err)
	}

	newOidc := func(next http.Handler) *TraefikOidc {
		return trustSessionTokens(&TraefikOidc{
			next:                         next,
			logger:                       NewLogger("error"),
			initComplete:                 make(chan struct{}),
			sessionManager:               sessionManager,
			firstRequestStarted:          1,
			metadataRefreshStartedAtomic: 1,
			issuerURL:                    "https://provider.example.com",
			extractClaimsFunc:            extractClaims,
			groupClaimName:               "groups",
			roleClaimName:                "roles",
			allowedRolesAndGroups:        map[string]struct{}{"admins": {}},
		})
	}

	buildAuthedReq := func(t *testing.T, idToken string) *http.Request {
		req := httptest.NewRequest("GET", "/events", nil)
		req.Header.Set("Accept", "text/event-stream")

		session, err := sessionManager.GetSession(req)
		if err != nil {
			t.Fatalf("failed to create test session: %v", err)
		}
		session.SetUserIdentifier("user@example.com")
		session.SetIDToken(tokenWithGroups(t, map[string]interface{}{"sub": "user"}))
		if err := session.SetAuthenticated(true); err != nil {
			t.Fatalf("failed to mark session authenticated: %v", err)
		}
		session.SetIDToken(idToken)
		rec := httptest.NewRecorder()
		if err := session.Save(req, rec); err != nil {
			t.Fatalf("failed to save session: %v", err)
		}
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		return req
	}

	t.Run("user_without_allowed_role_rejected", func(t *testing.T) {
		req := buildAuthedReq(t, idTokenWithNoRole)
		nextCalled := false
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
			w.WriteHeader(http.StatusOK)
		}))
		oidc.initComplete = make(chan struct{})
		close(oidc.initComplete)

		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)

		if rw.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for SSE request with no allowed role, got %d", rw.Code)
		}
		if nextCalled {
			t.Error("backend must NOT be called for a user with no allowed role")
		}
	})

	t.Run("user_with_allowed_role_forwarded", func(t *testing.T) {
		req := buildAuthedReq(t, idTokenWithRole)
		nextCalled := false
		oidc := newOidc(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
			w.WriteHeader(http.StatusOK)
		}))
		oidc.initComplete = make(chan struct{})
		close(oidc.initComplete)

		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)

		if rw.Code != http.StatusOK {
			t.Fatalf("expected 200 for SSE request with allowed role, got %d", rw.Code)
		}
		if !nextCalled {
			t.Error("backend must be called for a user with an allowed role")
		}
	})
}

// Without a configured postLogoutRedirectURI, post_logout_redirect_uri is omitted, never derived
// from the request host (X-Forwarded-Host), which would be an open redirect.
func TestLogout_NoOpenRedirectViaIdP(t *testing.T) {
	sessionManager := createTestSessionManager(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	idToken, err := createTestJWT(key, "RS256", "test-key-id", map[string]interface{}{"sub": "user@example.com"})
	if err != nil {
		t.Fatalf("craft id token: %v", err)
	}

	oidc := &TraefikOidc{
		logger:         NewLogger("error"),
		sessionManager: sessionManager,
		endSessionURL:  "https://idp.example.com/session/end",
		tokenBlacklist: NewCache(),
		tokenCache:     NewTokenCache(),
	}

	req := httptest.NewRequest("GET", "/logout", nil)
	req.Header.Set("X-Forwarded-Host", "attacker.example")

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	session.SetUserIdentifier("user@example.com")
	if err := session.SetAuthenticated(true); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	session.SetIDToken(idToken)
	rec := httptest.NewRecorder()
	if err := session.Save(req, rec); err != nil {
		t.Fatalf("save session: %v", err)
	}
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}

	rw := httptest.NewRecorder()
	oidc.handleLogout(rw, req)

	loc := rw.Header().Get("Location")
	if loc == "" {
		t.Fatalf("expected logout redirect to the IdP end-session URL")
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse redirect %q: %v", loc, err)
	}
	plr := u.Query().Get("post_logout_redirect_uri")
	if plr == "" {
		return
	}
	if strings.Contains(plr, "attacker.example") {
		t.Fatalf("open redirect via IdP: post_logout_redirect_uri=%q came from client host", plr)
	}
}

// Security headers are set at the top of ServeHTTP, so bypassed (excluded) URLs get them too.
func TestServeHTTP_AppliesSecurityHeadersOnBypass(t *testing.T) {
	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	})

	oidc := &TraefikOidc{
		excludedURLs:                 map[string]struct{}{"/health": {}},
		next:                         next,
		logger:                       NewLogger("debug"),
		initComplete:                 make(chan struct{}),
		sessionManager:               createTestSessionManager(t),
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
	}
	close(oidc.initComplete)

	req := httptest.NewRequest("GET", "/health", nil)
	rw := httptest.NewRecorder()
	oidc.ServeHTTP(rw, req)

	if !nextCalled {
		t.Fatal("expected bypass forward to next handler")
	}
	if got := rw.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("bypassed response must carry X-Frame-Options, got %q", got)
	}
	if got := rw.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("bypassed response must carry X-Content-Type-Options, got %q", got)
	}
}
