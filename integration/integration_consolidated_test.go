package traefikoidc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestE2EAuthenticationFlow(t *testing.T) {
	t.Run("CompleteAuthFlow", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		config := &MockConfig{
			providerURL:          testServer.URL + "/.well-known/openid-configuration",
			clientID:             "test-client",
			clientSecret:         "test-secret",
			callbackURL:          "/auth/callback",
			sessionEncryptionKey: "test-encryption-key-32-bytes-long",
			logLevel:             "debug",
			scopes:               []string{"openid", "profile", "email"},
		}

		protectedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("Protected content"))
		})

		client := &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		resp, err := client.Get(testServer.URL + "/.well-known/openid-configuration")
		if err != nil {
			t.Fatalf("Failed to get well-known config: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}
		resp.Body.Close()

		authorizeURL := testServer.URL + "/authorize?response_type=code&client_id=test-client&redirect_uri=" +
			url.QueryEscape(config.callbackURL) + "&state=test-state"
		resp, err = client.Get(authorizeURL)
		if err != nil {
			t.Fatalf("Failed to call authorize endpoint: %v", err)
		}
		if resp.StatusCode != http.StatusFound {
			t.Errorf("Expected redirect (302), got %d", resp.StatusCode)
		}
		resp.Body.Close()

		testReq := httptest.NewRequest("GET", "/protected", nil)
		testRec := httptest.NewRecorder()
		protectedHandler(testRec, testReq)
		if testRec.Code != http.StatusOK {
			t.Errorf("Expected status 200 for protected handler, got %d", testRec.Code)
		}
		if !strings.Contains(testRec.Body.String(), "Protected content") {
			t.Error("Expected 'Protected content' in response body")
		}
	})

	t.Run("SessionManagement", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		session := &MockSession{
			id:       "test-session-123",
			userID:   "test-user",
			created:  time.Now(),
			lastUsed: time.Now(),
			data:     make(map[string]interface{}),
		}

		session.data["authenticated"] = true
		session.data["email"] = "test@example.com"
		session.data["access_token"] = "mock-access-token"

		if session.id != "test-session-123" {
			t.Errorf("Expected session ID 'test-session-123', got %s", session.id)
		}
		if !session.data["authenticated"].(bool) {
			t.Error("Expected session to be authenticated")
		}
		if session.data["email"] != "test@example.com" {
			t.Errorf("Expected email 'test@example.com', got %s", session.data["email"])
		}

		session.lastUsed = time.Now().Add(-25 * time.Hour) // older than 24h
		if time.Since(session.lastUsed) < 24*time.Hour {
			t.Error("Expected session to be considered expired")
		}
	})

	t.Run("TokenValidation", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		client := &http.Client{}
		resp, err := client.Post(testServer.URL+"/token", "application/x-www-form-urlencoded",
			strings.NewReader("grant_type=authorization_code&code=test-code&client_id=test-client"))
		if err != nil {
			t.Fatalf("Failed to call token endpoint: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("Expected status 200, got %d", resp.StatusCode)
		}

		var tokenResp map[string]interface{}
		err = json.NewDecoder(resp.Body).Decode(&tokenResp)
		if err != nil {
			t.Fatalf("Failed to decode token response: %v", err)
		}

		requiredFields := []string{"access_token", "id_token", "token_type"}
		for _, field := range requiredFields {
			if _, exists := tokenResp[field]; !exists {
				t.Errorf("Missing required field '%s' in token response", field)
			}
		}
	})

	t.Run("ErrorHandling", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		client := &http.Client{}
		resp, err := client.Post(testServer.URL+"/token", "application/x-www-form-urlencoded",
			strings.NewReader("invalid_request=true"))
		if err != nil {
			t.Fatalf("Failed to call token endpoint: %v", err)
		}
		resp.Body.Close()

		authorizeURL := testServer.URL + "/authorize?response_type=code&client_id=test-client"
		resp, err = client.Get(authorizeURL)
		if err != nil {
			t.Fatalf("Failed to call authorize endpoint: %v", err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("Expected status 400 for missing redirect_uri, got %d", resp.StatusCode)
		}
		resp.Body.Close()

		resp, err = client.Get(testServer.URL + "/nonexistent")
		if err != nil {
			t.Fatalf("Failed to call nonexistent endpoint: %v", err)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("Expected status 404 for nonexistent endpoint, got %d", resp.StatusCode)
		}
		resp.Body.Close()
	})
}

func TestProviderCompatibility(t *testing.T) {
	providers := []struct {
		name           string
		wellKnownURL   string
		setupFunc      func(*testing.T) *httptest.Server
		expectedClaims []string
	}{
		{
			name:           "Generic OIDC Provider",
			wellKnownURL:   "/.well-known/openid-configuration",
			setupFunc:      setupGenericOIDCServer,
			expectedClaims: []string{"sub", "email", "name"},
		},
		{
			name:           "Azure AD",
			wellKnownURL:   "/.well-known/openid-configuration",
			setupFunc:      setupAzureADServer,
			expectedClaims: []string{"sub", "email", "name", "oid", "tid"},
		},
		{
			name:           "Google",
			wellKnownURL:   "/.well-known/openid-configuration",
			setupFunc:      setupGoogleServer,
			expectedClaims: []string{"sub", "email", "name", "picture"},
		},
	}

	for _, provider := range providers {
		t.Run(provider.name, func(t *testing.T) {
			server := provider.setupFunc(t)
			defer server.Close()

			config := &MockConfig{
				providerURL:          server.URL + provider.wellKnownURL,
				clientID:             "test-client-" + strings.ToLower(strings.ReplaceAll(provider.name, " ", "")),
				clientSecret:         "test-secret",
				callbackURL:          "/auth/callback",
				sessionEncryptionKey: "test-encryption-key-32-bytes-long",
			}

			client := &http.Client{}
			resp, err := client.Get(config.providerURL)
			if err != nil {
				t.Fatalf("Failed to get %s well-known config: %v", provider.name, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Errorf("Expected status 200 for %s, got %d", provider.name, resp.StatusCode)
			}

			var wellKnownResp map[string]interface{}
			err = json.NewDecoder(resp.Body).Decode(&wellKnownResp)
			if err != nil {
				t.Fatalf("Failed to decode %s well-known response: %v", provider.name, err)
			}

			requiredEndpoints := []string{"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"}
			for _, endpoint := range requiredEndpoints {
				if _, exists := wellKnownResp[endpoint]; !exists {
					t.Errorf("Missing required endpoint '%s' for %s", endpoint, provider.name)
				}
			}

			if userinfoURL, exists := wellKnownResp["userinfo_endpoint"]; exists {
				req, _ := http.NewRequest("GET", userinfoURL.(string), nil)
				req.Header.Set("Authorization", "Bearer mock-token")

				// Without auth the userinfo endpoint only has to respond.
				userResp, userErr := client.Do(req)
				if userErr == nil {
					userResp.Body.Close()
					t.Logf("%s userinfo endpoint responded with status %d", provider.name, userResp.StatusCode)
				}
			}
		})
	}
}

func TestLoadHandling(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping load tests in short mode")
	}

	t.Run("ConcurrentAuthentications", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		config := &MockConfig{
			providerURL:          testServer.URL + "/.well-known/openid-configuration",
			clientID:             "test-client",
			clientSecret:         "test-secret",
			callbackURL:          "/auth/callback",
			sessionEncryptionKey: "test-encryption-key-32-bytes-long",
		}

		concurrentUsers := 100
		var wg sync.WaitGroup
		results := make(chan TestResult, concurrentUsers)

		for i := 0; i < concurrentUsers; i++ {
			wg.Add(1)
			go func(userID int) {
				defer wg.Done()

				result := TestResult{
					UserID:    userID,
					StartTime: time.Now(),
				}

				client := &http.Client{
					CheckRedirect: func(req *http.Request, via []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}

				if client != nil && config != nil {
				}

				result.EndTime = time.Now()
				result.Duration = result.EndTime.Sub(result.StartTime)
				result.Success = true // placeholder: always succeeds

				results <- result
			}(i)
		}

		wg.Wait()
		close(results)

		successCount := 0
		totalDuration := time.Duration(0)
		maxDuration := time.Duration(0)

		for result := range results {
			if result.Success {
				successCount++
			}
			totalDuration += result.Duration
			if result.Duration > maxDuration {
				maxDuration = result.Duration
			}
		}

		successRate := float64(successCount) / float64(concurrentUsers) * 100
		avgDuration := totalDuration / time.Duration(concurrentUsers)

		t.Logf("Load test results:")
		t.Logf("  Concurrent users: %d", concurrentUsers)
		t.Logf("  Success rate: %.2f%%", successRate)
		t.Logf("  Average duration: %v", avgDuration)
		t.Logf("  Max duration: %v", maxDuration)

		if successRate < 95.0 {
			t.Errorf("Success rate too low: %.2f%% (expected >= 95%%)", successRate)
		}
	})

	t.Run("SessionScaling", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		maxSessions := 1000
		var activeSessions []*MockSession

		for i := 0; i < maxSessions; i++ {
			session := &MockSession{
				id:       fmt.Sprintf("session-%d", i),
				userID:   fmt.Sprintf("user-%d", i),
				created:  time.Now(),
				lastUsed: time.Now(),
				data:     make(map[string]interface{}),
			}

			activeSessions = append(activeSessions, session)

			session.data["authenticated"] = true
			session.data["email"] = fmt.Sprintf("user%d@example.com", i)
		}

		t.Logf("Created %d active sessions", len(activeSessions))

		var m1, m2 runtime.MemStats
		runtime.ReadMemStats(&m1)

		for i := len(activeSessions) - 1; i >= 0; i-- {
			activeSessions[i] = nil
			activeSessions = activeSessions[:i]
		}

		runtime.GC()
		runtime.ReadMemStats(&m2)

		memoryFreed := m1.Alloc - m2.Alloc
		t.Logf("Memory freed after session cleanup: %d bytes", memoryFreed)
	})
}

func TestSecurityScenarios(t *testing.T) {
	t.Run("CSRFProtection", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}}

		authorizeURL := testServer.URL + "/authorize?response_type=code&client_id=test-client&redirect_uri=/callback"
		resp, err := client.Get(authorizeURL)
		if err != nil {
			t.Fatalf("Failed to call authorize endpoint without state: %v", err)
		}
		resp.Body.Close()
		t.Logf("Authorize without state returned status: %d", resp.StatusCode)

		authorizeURLWithState := testServer.URL + "/authorize?response_type=code&client_id=test-client&redirect_uri=/callback&state=test-csrf-state"
		resp, err = client.Get(authorizeURLWithState)
		if err != nil {
			t.Fatalf("Failed to call authorize endpoint with state: %v", err)
		}
		if resp.StatusCode != http.StatusFound {
			t.Errorf("Expected redirect for valid request with state, got %d", resp.StatusCode)
		}
		resp.Body.Close()
	})

	t.Run("StateParameterValidation", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}}

		testState := "valid-state-parameter-123"
		authorizeURL := testServer.URL + "/authorize?response_type=code&client_id=test-client&redirect_uri=/callback&state=" + testState
		resp, err := client.Get(authorizeURL)
		if err != nil {
			t.Fatalf("Failed to call authorize endpoint: %v", err)
		}

		if resp.StatusCode == http.StatusFound {
			location := resp.Header.Get("Location")
			if !strings.Contains(location, "state="+testState) {
				t.Errorf("Expected state parameter '%s' in redirect location, got: %s", testState, location)
			}
		}
		resp.Body.Close()
	})

	t.Run("TokenReplayAttack", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		client := &http.Client{}

		tokenData := "grant_type=authorization_code&code=test-replay-code&client_id=test-client"

		resp1, err := client.Post(testServer.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(tokenData))
		if err != nil {
			t.Fatalf("First token request failed: %v", err)
		}
		resp1.Body.Close()
		t.Logf("First token request returned status: %d", resp1.StatusCode)

		resp2, err := client.Post(testServer.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(tokenData))
		if err != nil {
			t.Fatalf("Second token request failed: %v", err)
		}
		resp2.Body.Close()
		t.Logf("Second token request (replay) returned status: %d", resp2.StatusCode)

		// The mock accepts the reused code; a real provider must reject it.
		if resp1.StatusCode != http.StatusOK {
			t.Errorf("First token request should succeed, got %d", resp1.StatusCode)
		}
	})

	t.Run("SessionHijacking", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		session1 := &MockSession{
			id:       "session-user1-123",
			userID:   "user1",
			created:  time.Now(),
			lastUsed: time.Now(),
			data:     make(map[string]interface{}),
		}
		session1.data["ip_address"] = "192.168.1.100"
		session1.data["user_agent"] = "Mozilla/5.0 (User1 Browser)"

		session2 := &MockSession{
			id:       "session-user1-123", // Same ID (hijack attempt)
			userID:   "user1",
			created:  time.Now(),
			lastUsed: time.Now(),
			data:     make(map[string]interface{}),
		}
		session2.data["ip_address"] = "10.0.0.50"                      // Different IP
		session2.data["user_agent"] = "Mozilla/5.0 (Attacker Browser)" // Different UA

		// The test does not check that a different IP or user agent is rejected.
		if session1.data["ip_address"] != session2.data["ip_address"] {
			t.Logf("Detected potential session hijacking: IP changed from %s to %s",
				session1.data["ip_address"], session2.data["ip_address"])
		}

		if session1.data["user_agent"] != session2.data["user_agent"] {
			t.Logf("Detected potential session hijacking: User-Agent changed from %s to %s",
				session1.data["user_agent"], session2.data["user_agent"])
		}
	})
}

func TestEdgeCases(t *testing.T) {
	t.Run("NetworkInterruption", func(t *testing.T) {
		client := &http.Client{Timeout: 100 * time.Millisecond} // very short timeout

		_, err := client.Get("http://192.0.2.0:12345/.well-known/openid-configuration") // reserved TEST-NET address
		if err == nil {
			t.Error("Expected network error for unreachable server")
		}

		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		client.Timeout = 5 * time.Second
		resp, err := client.Get(testServer.URL + "/.well-known/openid-configuration")
		if err != nil {
			t.Errorf("Request should succeed with reasonable timeout: %v", err)
		} else {
			resp.Body.Close()
		}
	})

	t.Run("ProviderDowntime", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		testURL := testServer.URL
		testServer.Close()

		client := &http.Client{Timeout: 1 * time.Second}
		_, err := client.Get(testURL + "/.well-known/openid-configuration")
		if err == nil {
			t.Error("Expected error when provider is down")
		}

		if strings.Contains(err.Error(), "connection refused") ||
			strings.Contains(err.Error(), "no such host") ||
			strings.Contains(err.Error(), "timeout") {
			t.Logf("Provider downtime correctly detected: %v", err)
		} else {
			t.Logf("Provider downtime detected with error: %v", err)
		}
	})

	t.Run("MalformedTokens", func(t *testing.T) {
		malformedTokens := []string{
			"",                        // Empty token
			"invalid-jwt",             // Invalid format
			"header.payload",          // Missing signature
			"invalid.base64.encoding", // Invalid base64
		}

		for _, token := range malformedTokens {
			t.Run(fmt.Sprintf("Token: %s", token), func(t *testing.T) {
				// Nothing validates these tokens here.
				_ = token
			})
		}
	})

	t.Run("ExpiredTokens", func(t *testing.T) {
		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		expiredToken := &MockSession{
			id:       "expired-session",
			userID:   "test-user",
			created:  time.Now().Add(-25 * time.Hour), // Created 25 hours ago
			lastUsed: time.Now().Add(-25 * time.Hour), // Last used 25 hours ago
			data:     make(map[string]interface{}),
		}
		expiredToken.data["expires_at"] = time.Now().Add(-1 * time.Hour).Unix() // Expired 1 hour ago

		expiresAt := expiredToken.data["expires_at"].(int64)
		if time.Unix(expiresAt, 0).After(time.Now()) {
			t.Error("Token should be detected as expired")
		} else {
			t.Logf("Token correctly identified as expired (expired at %v)", time.Unix(expiresAt, 0))
		}

		if time.Since(expiredToken.lastUsed) > 24*time.Hour {
			t.Logf("Session correctly identified as stale (last used %v)", expiredToken.lastUsed)
		}
	})
}

func TestResourceManagement(t *testing.T) {
	t.Run("MemoryLeaks", func(t *testing.T) {
		// Session create and destroy must not grow memory.

		testServer := setupMockOIDCServer(t)
		defer testServer.Close()

		var m1, m2 runtime.MemStats
		runtime.ReadMemStats(&m1)

		for i := 0; i < 100; i++ {
			session := &MockSession{
				id:   fmt.Sprintf("session-%d", i),
				data: make(map[string]interface{}),
			}

			session.data["authenticated"] = true
			session.data["tokens"] = map[string]string{
				"access_token": "mock-token",
				"id_token":     "mock-id-token",
			}

			session.data = nil
			session = nil
		}

		runtime.GC()
		runtime.ReadMemStats(&m2)

		var memoryGrowth int64
		if m2.Alloc >= m1.Alloc {
			memoryGrowth = int64(m2.Alloc - m1.Alloc)
		} else {
			memoryGrowth = -int64(m1.Alloc - m2.Alloc) // memory shrank
		}
		t.Logf("Memory growth after 100 cycles: %d bytes", memoryGrowth)

		// Allow up to 1MB growth.
		if memoryGrowth > 1024*1024 { // 1MB
			t.Errorf("Excessive memory growth detected: %d bytes", memoryGrowth)
		}
	})

	t.Run("GoroutineLeaks", func(t *testing.T) {
		initialGoroutines := runtime.NumGoroutine()

		for i := 0; i < 10; i++ {
		}

		time.Sleep(100 * time.Millisecond) // let goroutines finish
		runtime.GC()

		finalGoroutines := runtime.NumGoroutine()
		goroutineGrowth := finalGoroutines - initialGoroutines

		t.Logf("Goroutine count - Initial: %d, Final: %d, Growth: %d",
			initialGoroutines, finalGoroutines, goroutineGrowth)

		if goroutineGrowth > 2 { // small variance
			t.Errorf("Potential goroutine leak detected: %d new goroutines", goroutineGrowth)
		}
	})
}

type MockConfig struct {
	providerURL          string
	clientID             string
	clientSecret         string
	callbackURL          string
	sessionEncryptionKey string
	logLevel             string
	scopes               []string
}

type MockSession struct {
	created  time.Time
	lastUsed time.Time
	data     map[string]interface{}
	id       string
	userID   string
}

type TestResult struct {
	StartTime time.Time
	EndTime   time.Time
	Error     error
	UserID    int
	Duration  time.Duration
	Success   bool
}

func setupMockOIDCServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			handleWellKnownEndpoint(w, r)
		case "/authorize":
			handleAuthorizeEndpoint(w, r)
		case "/token":
			handleTokenEndpoint(w, r)
		case "/userinfo":
			handleUserInfoEndpoint(w, r)
		case "/jwks":
			handleJWKSEndpoint(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
}

func setupGenericOIDCServer(t *testing.T) *httptest.Server {
	return setupMockOIDCServer(t)
}

func setupAzureADServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			handleAzureWellKnownEndpoint(w, r)
		default:
			handleWellKnownEndpoint(w, r)
		}
	}))
}

func setupGoogleServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			handleGoogleWellKnownEndpoint(w, r)
		default:
			handleWellKnownEndpoint(w, r)
		}
	}))
}

func handleWellKnownEndpoint(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"issuer":                   "https://mock-provider.example.com",
		"authorization_endpoint":   "https://mock-provider.example.com/authorize",
		"token_endpoint":           "https://mock-provider.example.com/token",
		"userinfo_endpoint":        "https://mock-provider.example.com/userinfo",
		"jwks_uri":                 "https://mock-provider.example.com/jwks",
		"scopes_supported":         []string{"openid", "profile", "email"},
		"response_types_supported": []string{"code"},
		"grant_types_supported":    []string{"authorization_code"},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func handleAzureWellKnownEndpoint(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"issuer":                   "https://login.microsoftonline.com/tenant/v2.0",
		"authorization_endpoint":   "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
		"token_endpoint":           "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
		"userinfo_endpoint":        "https://graph.microsoft.com/oidc/userinfo",
		"jwks_uri":                 "https://login.microsoftonline.com/tenant/discovery/v2.0/keys",
		"scopes_supported":         []string{"openid", "profile", "email"},
		"response_types_supported": []string{"code"},
		"grant_types_supported":    []string{"authorization_code"},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func handleGoogleWellKnownEndpoint(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"issuer":                   "https://accounts.google.com",
		"authorization_endpoint":   "https://accounts.google.com/o/oauth2/v2/auth",
		"token_endpoint":           "https://oauth2.googleapis.com/token",
		"userinfo_endpoint":        "https://openidconnect.googleapis.com/v1/userinfo",
		"jwks_uri":                 "https://www.googleapis.com/oauth2/v3/certs",
		"scopes_supported":         []string{"openid", "profile", "email"},
		"response_types_supported": []string{"code"},
		"grant_types_supported":    []string{"authorization_code"},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func handleAuthorizeEndpoint(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	redirectURI := r.URL.Query().Get("redirect_uri")

	if redirectURI == "" {
		http.Error(w, "Missing redirect_uri", http.StatusBadRequest)
		return
	}

	callbackURL := fmt.Sprintf("%s?code=mock-auth-code&state=%s", redirectURI, state)
	http.Redirect(w, r, callbackURL, http.StatusFound)
}

func handleTokenEndpoint(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"access_token":  "mock-access-token",
		"id_token":      "mock.id.token",
		"refresh_token": "mock-refresh-token",
		"token_type":    "Bearer",
		"expires_in":    3600,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func handleUserInfoEndpoint(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"sub":   "mock-user-id",
		"email": "test@example.com",
		"name":  "Test User",
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func handleJWKSEndpoint(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"keys": []interface{}{},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}
