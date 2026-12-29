package traefikoidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExchangeCodeForToken_Comprehensive(t *testing.T) {
	tests := []struct {
		setupMock     func(*httptest.Server) *TraefikOidc
		validateFunc  func(*testing.T, *TokenResponse, error)
		name          string
		grantType     string
		code          string
		redirectURL   string
		codeVerifier  string
		expectedError string
		wantErr       bool
	}{
		{
			name:         "successful authorization code exchange",
			grantType:    "authorization_code",
			code:         "valid_auth_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				if resp == nil {
					t.Error("expected token response, got nil")
					return
				}
				if resp.AccessToken == "" {
					t.Error("expected access token, got empty")
				}
				if resp.IDToken == "" {
					t.Error("expected ID token, got empty")
				}
				if resp.RefreshToken == "" {
					t.Error("expected refresh token, got empty")
				}
				if resp.TokenType != "Bearer" {
					t.Errorf("expected token type Bearer, got %s", resp.TokenType)
				}
				if resp.ExpiresIn <= 0 {
					t.Error("expected positive expires_in value")
				}
			},
			wantErr: false,
		},
		{
			name:         "successful authorization code exchange with PKCE",
			grantType:    "authorization_code",
			code:         "valid_auth_code_pkce",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "test_verifier_string_that_is_long_enough", // trufflehog:ignore synthetic PKCE test value
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					enablePKCE:   true,
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				if resp == nil {
					t.Error("expected token response, got nil")
					return
				}
				if resp.AccessToken == "" {
					t.Error("expected access token, got empty")
				}
			},
			wantErr: false,
		},
		{
			name:         "invalid authorization code",
			grantType:    "authorization_code",
			code:         "invalid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/invalid",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected error for invalid code, got nil")
					return
				}
				if !strings.Contains(err.Error(), "invalid_grant") {
					t.Errorf("expected invalid_grant error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "invalid_grant",
		},
		{
			name:         "expired authorization code",
			grantType:    "authorization_code",
			code:         "expired_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/expired",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected error for expired code, got nil")
					return
				}
				if !strings.Contains(err.Error(), "expired") {
					t.Errorf("expected expired error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "expired",
		},
		{
			name:         "network timeout during token exchange",
			grantType:    "authorization_code",
			code:         "valid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/timeout",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 100 * time.Millisecond,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected timeout error, got nil")
					return
				}
				if !strings.Contains(err.Error(), "timeout") && !strings.Contains(err.Error(), "deadline") {
					t.Errorf("expected timeout error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "timeout",
		},
		{
			name:         "server returns 500 error",
			grantType:    "authorization_code",
			code:         "valid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/error",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected server error, got nil")
					return
				}
				if !strings.Contains(err.Error(), "500") && !strings.Contains(err.Error(), "server_error") {
					t.Errorf("expected server error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "server_error",
		},
		{
			name:         "malformed JSON response",
			grantType:    "authorization_code",
			code:         "valid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/malformed",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected JSON parse error, got nil")
					return
				}
				if !strings.Contains(err.Error(), "json") && !strings.Contains(err.Error(), "unmarshal") && !strings.Contains(err.Error(), "invalid character") {
					t.Errorf("expected JSON error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "json",
		},
		{
			name:         "missing required tokens in response",
			grantType:    "authorization_code",
			code:         "valid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/incomplete",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err != nil {
					t.Logf("got error: %v", err)
				}
				if resp == nil {
					t.Error("expected partial token response, got nil")
					return
				}
				// An incomplete response is accepted.
				if resp.AccessToken == "" && resp.IDToken == "" {
					t.Error("expected at least one token in response")
				}
			},
			wantErr: false,
		},
		{
			name:         "context cancellation during exchange",
			grantType:    "authorization_code",
			code:         "valid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/slow",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected context cancellation error, got nil")
					return
				}
				if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "canceled") && !strings.Contains(err.Error(), "deadline exceeded") {
					t.Errorf("expected context canceled error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "canceled",
		},
		{
			name:         "rate limiting response",
			grantType:    "authorization_code",
			code:         "valid_code",
			redirectURL:  "https://example.com/callback",
			codeVerifier: "",
			setupMock: func(server *httptest.Server) *TraefikOidc {
				return &TraefikOidc{
					tokenURL:     server.URL + "/token/ratelimit",
					clientID:     "test_client",
					audience:     "test_client",
					clientSecret: "test_secret",
					tokenHTTPClient: &http.Client{
						Timeout: 10 * time.Second,
					},
					logger:       NewLogger("debug"),
					initComplete: make(chan struct{}),
				}
			},
			validateFunc: func(t *testing.T, resp *TokenResponse, err error) {
				if err == nil {
					t.Error("expected rate limit error, got nil")
					return
				}
				if !strings.Contains(err.Error(), "429") && !strings.Contains(err.Error(), "rate") {
					t.Errorf("expected rate limit error, got: %v", err)
				}
			},
			wantErr:       true,
			expectedError: "rate",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}

				body, _ := io.ReadAll(r.Body)
				values, _ := url.ParseQuery(string(body))

				if values.Get("grant_type") == "" || values.Get("client_id") == "" {
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{
						"error": "invalid_request",
					})
					return
				}

				switch r.URL.Path {
				case "/token":
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(TokenResponse{
						AccessToken:  "test_access_token",
						IDToken:      "test_id_token",
						RefreshToken: "test_refresh_token",
						TokenType:    "Bearer",
						ExpiresIn:    3600,
					})

				case "/token/invalid":
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{
						"error":             "invalid_grant",
						"error_description": "The authorization code is invalid",
					})

				case "/token/expired":
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{
						"error":             "invalid_grant",
						"error_description": "The authorization code has expired",
					})

				case "/token/timeout":
					time.Sleep(200 * time.Millisecond)
					w.WriteHeader(http.StatusOK)

				case "/token/error":
					w.WriteHeader(http.StatusInternalServerError)
					json.NewEncoder(w).Encode(map[string]string{
						"error": "server_error",
					})

				case "/token/malformed":
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(`{"access_token": "test", invalid json`))

				case "/token/incomplete":
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(map[string]interface{}{
						"access_token": "partial_token",
						"token_type":   "Bearer",
						"expires_in":   3600,
					})

				case "/token/slow":
					time.Sleep(5 * time.Second)
					w.WriteHeader(http.StatusOK)

				case "/token/ratelimit":
					w.WriteHeader(http.StatusTooManyRequests)
					json.NewEncoder(w).Encode(map[string]string{
						"error": "rate_limit_exceeded",
					})

				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			oidc := tt.setupMock(server)

			ctx := context.Background()
			if tt.name == "context cancellation during exchange" {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
				defer cancel()
				resp, err := oidc.ExchangeCodeForToken(ctx, tt.grantType, tt.code, tt.redirectURL, tt.codeVerifier)
				tt.validateFunc(t, resp, err)
				return
			}

			resp, err := oidc.ExchangeCodeForToken(ctx, tt.grantType, tt.code, tt.redirectURL, tt.codeVerifier)

			if tt.wantErr && err == nil {
				t.Errorf("expected error containing %q, got nil", tt.expectedError)
			} else if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}

			if tt.validateFunc != nil {
				tt.validateFunc(t, resp, err)
			}
		})
	}
}

func TestExchangeCodeForToken_Integration(t *testing.T) {
	t.Run("multiple concurrent exchanges", func(t *testing.T) {
		// Atomic counter gives unique tokens under -race.
		var tokenCounter int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(10 * time.Millisecond)

			tokenID := atomic.AddInt64(&tokenCounter, 1)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  fmt.Sprintf("token_%d", tokenID),
				IDToken:      "test_id_token",
				RefreshToken: "test_refresh_token",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			})
		}))
		defer server.Close()

		oidc := &TraefikOidc{
			tokenURL:     server.URL + "/token",
			clientID:     "test_client",
			audience:     "test_client",
			clientSecret: "test_secret",
			tokenHTTPClient: &http.Client{
				Timeout: 10 * time.Second,
			},
			logger:       NewLogger("debug"),
			initComplete: make(chan struct{}),
		}

		const numRequests = 10
		results := make(chan *TokenResponse, numRequests)
		errors := make(chan error, numRequests)

		for i := 0; i < numRequests; i++ {
			go func(idx int) {
				ctx := context.Background()
				resp, err := oidc.ExchangeCodeForToken(
					ctx,
					"authorization_code",
					fmt.Sprintf("code_%d", idx),
					"https://example.com/callback",
					"",
				)
				if err != nil {
					errors <- err
				} else {
					results <- resp
				}
			}(i)
		}

		successCount := 0
		errorCount := 0
		tokens := make(map[string]bool)

		for i := 0; i < numRequests; i++ {
			select {
			case resp := <-results:
				successCount++
				if _, exists := tokens[resp.AccessToken]; exists {
					t.Error("duplicate access token received")
				}
				tokens[resp.AccessToken] = true
			case err := <-errors:
				errorCount++
				t.Errorf("unexpected error in concurrent request: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("timeout waiting for concurrent requests")
			}
		}

		if successCount != numRequests {
			t.Errorf("expected %d successful exchanges, got %d", numRequests, successCount)
		}
		if errorCount > 0 {
			t.Errorf("got %d errors in concurrent exchanges", errorCount)
		}
	})

	t.Run("retry on transient failure", func(t *testing.T) {
		attemptCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attemptCount++

			// First attempt fails, second succeeds.
			if attemptCount == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  "retry_success_token",
				IDToken:      "test_id_token",
				RefreshToken: "test_refresh_token",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			})
		}))
		defer server.Close()

		oidc := &TraefikOidc{
			tokenURL:     server.URL + "/token",
			clientID:     "test_client",
			audience:     "test_client",
			clientSecret: "test_secret",
			tokenHTTPClient: &http.Client{
				Timeout: 10 * time.Second,
			},
			logger:       NewLogger("debug"),
			initComplete: make(chan struct{}),
		}

		ctx := context.Background()
		_, err := oidc.ExchangeCodeForToken(ctx, "authorization_code", "test_code", "https://example.com/callback", "")

		if err == nil {
			t.Error("expected error on first attempt")
		}

		resp, err := oidc.ExchangeCodeForToken(ctx, "authorization_code", "test_code", "https://example.com/callback", "")

		if err != nil {
			t.Errorf("unexpected error on retry: %v", err)
		}
		if resp == nil || resp.AccessToken != "retry_success_token" {
			t.Error("expected successful response on retry")
		}
		if attemptCount != 2 {
			t.Errorf("expected 2 attempts, got %d", attemptCount)
		}
	})
}
