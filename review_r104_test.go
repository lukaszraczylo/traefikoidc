package traefikoidc

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// An inactive introspection result is not cached, so a re-issued token with the same string is
// accepted.
func TestIntrospectToken_NegativeResultNotCached(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		// First call revoked, second active.
		_ = json.NewEncoder(w).Encode(map[string]any{"active": n > 1})
	}))
	defer srv.Close()

	oidc := &TraefikOidc{
		providerURL:        "https://provider.example.com",
		logger:             NewLogger("error"),
		clientID:           "test-client",
		clientSecret:       "test-secret",
		httpClient:         http.DefaultClient,
		introspectionCache: NewCache(),
	}
	metadata := &ProviderMetadata{
		Issuer:   "https://provider.example.com",
		AuthURL:  "https://provider.example.com/authorize",
		TokenURL: "https://provider.example.com/token",
		JWKSURL:  "https://provider.example.com/jwks",
	}
	// configIntrospectionURL skips the same-host pin: it is trusted like providerURL.
	oidc.configIntrospectionURL = srv.URL
	oidc.updateMetadataEndpoints(metadata)

	first, err := oidc.introspectToken("tok")
	if err != nil {
		t.Fatalf("first introspectToken: %v", err)
	}
	if first.Active {
		t.Fatal("first introspection result must be inactive")
	}

	second, err := oidc.introspectToken("tok")
	if err != nil {
		t.Fatalf("second introspectToken: %v", err)
	}
	if !second.Active {
		t.Fatal("re-issued token (2nd call) must be re-introspected, not served from a stale negative cache entry")
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("introspection endpoint hits = %d, want 2 (negative result must not be cached)", got)
	}
}

// A refreshed ID token with a different identity must abort the refresh, not replace the session's
// user.
func TestRefreshToken_IdentityNotSubstituted(t *testing.T) {
	testLogger := newNoOpLogger()

	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false, "", "", 0,
		testLogger,
	)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sessionManager.Shutdown()

	oidc := &TraefikOidc{
		logger:        testLogger,
		tokenVerifier: &EnhancedMockTokenVerifier{Err: nil},
		extractClaimsFunc: func(token string) (map[string]interface{}, error) {
			// A different email than the session holds.
			return map[string]interface{}{"email": "other@example.com", "sub": "orig-sub"}, nil
		},
		userIdentifierClaim: "email",
		tokenExchanger: &EnhancedMockTokenExchanger{
			RefreshTokenFunc: func(rt string) (*TokenResponse, error) {
				return &TokenResponse{IDToken: "valid-idtoken", AccessToken: "new-access-token"}, nil
			},
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	defer session.returnToPoolSafely()
	session.SetRefreshToken("refresh-token")
	session.SetAccessToken("old-access-token-value-abcdefghij")
	session.SetUserIdentifier("original@example.com")

	// The differing identity aborts the refresh.
	oidc.refreshToken(rw, req, session)
	if got := session.GetUserIdentifier(); got != "original@example.com" {
		t.Fatalf("refresh substituted the session identity; got %q, want original@example.com", got)
	}
}

// Retry runs inside the circuit breaker, so one logical operation counts once and cannot open the
// breaker by itself.
func TestExecuteTokenOperation_RetryInsideBreaker(t *testing.T) {
	logger := newNoOpLogger()
	manager := NewTokenResilienceManager(DefaultTokenResilienceConfig(), logger)
	t.Cleanup(manager.Close)

	var calls int32
	_ = manager.ExecuteTokenOperation(context.Background(), "test", false, func() error {
		atomic.AddInt32(&calls, 1)
		return errors.New("connection refused") // retryable
	})

	if got := manager.circuitBreaker.GetState(); got != CircuitBreakerClosed {
		t.Fatalf("breaker state = %v, want closed (one logical op with internal retries must count as one aggregate observation)", got)
	}
	if atomic.LoadInt32(&calls) == 0 {
		t.Fatal("operation was never attempted")
	}
}

// Session recovery must not use a session after Clear() returned it to the pool. Run with -race.
func TestRecoveryPath_NoSessionUseAfterReturn(t *testing.T) {
	oidc := &TraefikOidc{
		next:                         http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger:                       newNoOpLogger(),
		initComplete:                 make(chan struct{}),
		sessionManager:               createTestSessionManager(t),
		firstRequestStarted:          1,
		metadataRefreshStartedAtomic: 1,
		issuerURL:                    "https://provider.example.com",
		redirURLPath:                 "/callback",
		logoutURLPath:                "/logout",
		clientID:                     "test-client",
		audience:                     "test-client",
		authURL:                      "https://provider.example.com/auth",
	}
	close(oidc.initComplete)

	// A corrupted cookie forces the recovery path.
	req := httptest.NewRequest("GET", "/api/test", nil)
	req.AddCookie(&http.Cookie{Name: "_oidc_session", Value: "corrupted!!!invalid!!!"})

	// Concurrent acquirers can receive the cleared session.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s, err := oidc.sessionManager.GetSession(httptest.NewRequest(http.MethodGet, "/", nil))
				if err == nil && s != nil {
					s.returnToPoolSafely()
				}
			}
		}()
	}

	for i := 0; i < 500; i++ {
		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, req)
		if rw.Code != http.StatusFound && rw.Code != http.StatusSeeOther {
			t.Fatalf("recovery iter %d: expected auth redirect, got %d", i, rw.Code)
		}
	}
	close(stop)
	wg.Wait()
}

// Session.Clear() pools the object and the next GetSession can return the same one, so the old
// pointer must not be used.
func TestSessionClearThenReacquire_AliasesRootcause(t *testing.T) {
	sm := createTestSessionManager(t)
	rec := httptest.NewRecorder()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	s.SetUserIdentifier("original")

	if err := s.Clear(req, rec); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	// The object is pooled.
	if s.inUse.Load() {
		t.Fatalf("cleared session must be free (pooled) again, but is still marked in use")
	}

	// sync.Pool per-P LIFO returns it next.
	s2, err := sm.GetSession(httptest.NewRequest(http.MethodGet, "/b", nil))
	if err != nil {
		t.Fatalf("GetSession(reacquire): %v", err)
	}
	defer s2.returnToPoolSafely()
	if s != s2 {
		t.Logf("pool did not reuse the cleared session in this goroutine; the aliasing hazard is manager-dependent, but the recovery path must still mint a fresh session")
		return
	}
	if !s2.inUse.Load() {
		t.Fatalf("reacquired session must be marked in use")
	}
	if !s.inUse.Load() {
		t.Fatalf("the alias, if it were still held by the recovery flow, must reflect ownership — proving reuse-after-Clear would alias two owners")
	}
	// Both aliases see the write.
	s2.SetUserIdentifier("other")
	if got := s.GetUserIdentifier(); got != "other" {
		t.Fatalf("aliased object: write via reacquired holder must be visible via the stale pointer, got %q", got)
	}
}

// Numeric group and role items are stringified, not dropped.
func TestStringListFromClaim_NumericItemsStringified(t *testing.T) {
	got, ok := stringListFromClaim([]interface{}{"admin", json.Number("123"), map[string]interface{}{"k": "v"}})
	if !ok {
		t.Fatal("stringListFromClaim must accept a []interface{} seed")
	}
	want := []string{"admin", "123"}
	if len(got) != len(want) {
		t.Fatalf("stringListFromClaim = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("stringListFromClaim = %v, want %v", got, want)
		}
	}
}

// base64URLAlphabetRun returns n base64url bytes without repeats, so it passes
// detectRepeatedCharacters at any length.
func base64URLAlphabetRun(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[i%len(alphabet)]
	}
	return string(b)
}

// gzipBase64 builds a compressed cookie value in decompressTokenInternal's format; compressToken
// refuses inputs over 50KiB.
func gzipBase64(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(s)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// A compressed token whose decompressed length exceeds MaxChunks*MaxChunkSize must still be read:
// the budget applies to the stored form at write time. The test goes through GetToken so the
// result is observed.
func TestValidateChunkingEfficiency_NoRejectOnDecompressed(t *testing.T) {
	cm := NewChunkManager(NewLogger(""))
	defer cm.Shutdown()
	config := AccessTokenConfig // MaxChunks 50, MaxChunkSize maxCookieSize (1400): budget 70000 bytes

	// A 71022-byte JWT-shaped token: over MaxChunks*MaxChunkSize (70000) and within
	// validateTokenSize's limits.
	header := base64URLAlphabetRun(20)
	payload := base64URLAlphabetRun(70980)
	signature := base64URLAlphabetRun(20)
	original := header + "." + payload + "." + signature
	if got := len(original); got <= config.MaxChunks*config.MaxChunkSize {
		t.Fatalf("fixture too small: %d bytes, want > %d", got, config.MaxChunks*config.MaxChunkSize)
	}

	compressed := gzipBase64(t, original)

	result := cm.GetToken(compressed, true, nil, config)
	if result.Error != nil {
		t.Fatalf("GetToken rejected a large legitimately-compressed token: %v", result.Error)
	}
	if result.Token != original {
		t.Fatalf("GetToken did not reassemble the token unchanged: got %d bytes, want %d bytes", len(result.Token), len(original))
	}
}
