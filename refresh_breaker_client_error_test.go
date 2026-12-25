package traefikoidc

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lukaszraczylo/traefikoidc/internal/testutil/servers"
)

func TestServeHTTP_RejectedGrantsDoNotOpenRefreshBreaker(t *testing.T) {
	idpCfg := servers.DefaultConfig()
	idpCfg.RefreshError = &servers.OIDCError{Error: "invalid_grant"}
	idp := servers.NewOIDCServer(idpCfg)
	defer idp.Close()

	config := CreateConfig()
	config.ProviderURL = idp.URL
	config.ClientID = "breaker-client"
	config.ClientSecret = "breaker-secret"
	config.CallbackURL = "/oauth2/callback"
	config.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	config.StreamingRefresh = true
	reached := false
	handler, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached = true
	}), config, "breaker")
	if err != nil {
		t.Fatal(err)
	}
	oidc := handler.(*TraefikOidc)
	defer func() { _ = oidc.Close() }()

	b64 := base64.RawURLEncoding.EncodeToString
	payload := fmt.Sprintf(`{"email":"alice@example.com","exp":%d}`, time.Now().Add(-time.Minute).Unix())
	expired := b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64([]byte(payload)) + "." + b64([]byte("signature"))

	for user := 0; user < 6; user++ {
		setup := httptest.NewRequest(http.MethodGet, "/ws", nil)
		session, err := oidc.sessionManager.GetSession(setup)
		if err != nil {
			t.Fatal(err)
		}
		if err := session.SetAuthenticated(true); err != nil {
			t.Fatal(err)
		}
		session.SetUserIdentifier("alice@example.com")
		session.SetAccessToken(expired)
		session.SetRefreshToken(fmt.Sprintf("breaker-refresh-token-%d", user))
		rec := httptest.NewRecorder()
		if err := session.Save(setup, rec); err != nil {
			t.Fatal(err)
		}
		session.returnToPoolSafely()

		req := httptest.NewRequest(http.MethodGet, "/ws", nil)
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		rw := httptest.NewRecorder()
		reached = false
		before := idp.GetRequestCount()
		oidc.ServeHTTP(rw, req)
		if idp.GetRequestCount() == before {
			t.Fatalf("user %d: the refresh did not reach the provider", user)
		}
		if reached || rw.Code != http.StatusUnauthorized {
			t.Fatalf("user %d: reached=%t status=%d, want 401", user, reached, rw.Code)
		}
	}
}

func TestRefreshBreakerCountsOnlyProviderFailures(t *testing.T) {
	t.Parallel()
	status := func(code int) error { return &HTTPError{StatusCode: code, Message: "token endpoint"} }
	cases := []struct {
		name  string
		err   error
		opens bool
	}{
		{name: "400", err: status(400)},
		{name: "401", err: status(401)},
		{name: "403", err: status(403)},
		{name: "wrapped 400", err: fmt.Errorf("refresh: %w", status(400))},
		{name: "408", err: status(408), opens: true},
		{name: "429", err: status(429), opens: true},
		{name: "500", err: status(500), opens: true},
		{name: "transport", err: context.DeadlineExceeded, opens: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rc := NewRefreshCoordinator(DefaultRefreshCoordinatorConfig(), NewLogger("error"))
			defer rc.Shutdown()
			for i := 0; i < 10; i++ {
				token := fmt.Sprintf("token-%d", i)
				_, _ = rc.CoordinateRefresh(context.Background(), token, token, func() (*TokenResponse, error) { return nil, tc.err })
			}
			if open := !rc.circuitBreaker.AllowRequest(); open != tc.opens {
				t.Fatalf("open=%t, want %t", open, tc.opens)
			}
		})
	}
}

func TestRefreshBreakerClosesWhenProbeIsAnswered(t *testing.T) {
	t.Parallel()
	config := DefaultRefreshCoordinatorConfig()
	rc := NewRefreshCoordinator(config, NewLogger("error"))
	defer rc.Shutdown()
	rc.circuitBreaker.config.OpenDuration = time.Millisecond
	call := func(token string, code int) {
		_, _ = rc.CoordinateRefresh(context.Background(), token, token, func() (*TokenResponse, error) {
			return nil, &HTTPError{StatusCode: code}
		})
	}
	for i := 0; i < 10; i++ {
		call(fmt.Sprintf("down-%d", i), 500)
	}
	time.Sleep(5 * time.Millisecond)
	call("probe", 400)
	if got := rc.circuitBreaker.GetState(); got != "closed" {
		t.Fatalf("state=%s, want closed", got)
	}
}
