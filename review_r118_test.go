package traefikoidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// --- token-endpoint 5xx must be retryable ---

// exchangeTokens returns *HTTPError for non-200, so 5xx and 429 are classified as retryable.
func TestExchangeTokens_ReturnsHTTPErrorOn5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("upstream down"))
	}))
	defer srv.Close()

	oidc := &TraefikOidc{
		tokenURL:        srv.URL,
		tokenHTTPClient: srv.Client(),
	}

	_, err := oidc.exchangeTokens(context.Background(), "refresh_token", "rt", "", "")
	if err == nil {
		t.Fatal("expected error from 503 token endpoint")
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPError so 5xx can be retried, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("HTTPError StatusCode = %d, want 503", httpErr.StatusCode)
	}
}

func TestIsRetryableError_HTTPErrorStatus(t *testing.T) {
	re := &RetryExecutor{}
	cases := []struct {
		status int
		want   bool
	}{
		{500, true},
		{503, true},
		{429, true},
		{400, false},
		{0, false}, // status 0 carries a message only, not retryable
	}
	for _, c := range cases {
		err := &HTTPError{StatusCode: c.status, Message: "m"}
		if got := re.isRetryableError(err); got != c.want {
			t.Fatalf("isRetryableError(%d) = %v, want %v", c.status, got, c.want)
		}
	}
}

// --- bypass role gate falls back to access-token claims ---

// Without an ID token the SSE/WebSocket role gate reads access-token claims, like the normal path.
func TestApplyBypassUserHeaders_AccessTokenGroupFallback(t *testing.T) {
	sm := createTestSessionManager(t)

	base := httptest.NewRequest(http.MethodGet, "/stream", nil)
	baseRec := httptest.NewRecorder()
	session, err := sm.GetSession(base)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		t.Fatalf("SetAuthenticated: %v", err)
	}
	session.SetUserIdentifier("user@company.com")
	// Groups are in the access token; no ID token.
	session.SetAccessToken(tokenWithGroups(t, map[string]interface{}{"groups": []string{"team-a"}}))
	if err := session.Save(base, baseRec); err != nil {
		t.Fatalf("Save: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/stream", nil)
	for _, c := range baseRec.Result().Cookies() {
		req.AddCookie(c)
	}

	oidc := trustSessionTokens(&TraefikOidc{
		sessionManager:        sm,
		logger:                NewLogger("debug"),
		extractClaimsFunc:     extractClaims,
		groupClaimName:        "groups",
		allowedRolesAndGroups: map[string]struct{}{"team-a": {}},
	})

	ok, status := oidc.applyBypassUserHeaders(httptest.NewRecorder(), req, "test")
	if !ok {
		t.Fatalf("bypass role gate denied access-token group; got status %d, want granted", status)
	}
}

// --- Start/StopProfiling must not self-deadlock ---

func TestProfilingStartStop_NoSelfDeadlock(t *testing.T) {
	pm := NewProfilingManager(NewLogger("error"))

	started := make(chan error, 1)
	go func() {
		started <- pm.StartProfiling(ProfilingConfig{})
	}()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("StartProfiling error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("StartProfiling deadlocked (held write lock then re-acquired read lock)")
	}

	stopped := make(chan struct{})
	go func() {
		_, _ = pm.StopProfiling()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("StopProfiling deadlocked")
	}
}

// --- AnalyzeLeaks diffs against the baseline ---

func TestAnalyzeLeaks_GoroutineBaselineDiff(t *testing.T) {
	pm := NewProfilingManager(NewLogger("error"))

	// Start goroutines so the difference is positive whatever the ambient count.
	release := make(chan struct{})
	defer close(release)
	for i := 0; i < 30; i++ {
		go func() {
			<-release
		}()
	}

	// Baseline 0 goroutines, later snapshot with 30+.
	baseline := &MemorySnapshot{Goroutines: 0}
	current := &MemorySnapshot{}

	analysis := pm.AnalyzeLeaks(baseline, current)
	if analysis.GoroutineIncrease <= 10 {
		t.Fatalf("expected goroutine increase from baseline diff, got %d", analysis.GoroutineIncrease)
	}
	if !analysis.HasLeak {
		t.Fatal("expected a goroutine-leak flag given the baseline diff")
	}
}
