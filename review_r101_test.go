package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// buildURLWithParams keeps the query already on an endpoint URL; the plugin's params win.
func TestBuildURLWithParams_PreservesEndpointQuery(t *testing.T) {
	oidc := &TraefikOidc{logger: NewLogger("debug")}

	params := url.Values{}
	params.Set("client_id", "my-client")
	params.Set("redirect_uri", "https://app.example.com/callback")

	got := oidc.buildURLWithParams("https://api.example.com/authorize?provider=zanzibar&client_id=embedded", params)

	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse result: %v", err)
	}
	q := u.Query()

	if q.Get("provider") != "zanzibar" {
		t.Fatalf("pre-existing endpoint query param 'provider' was dropped; result %q", got)
	}
	if q.Get("client_id") != "my-client" {
		t.Fatalf("authoritative client_id must win over embedded one; got %q", q.Get("client_id"))
	}
	if q.Get("redirect_uri") != "https://app.example.com/callback" {
		t.Fatalf("authoritative redirect_uri missing; got %q", q.Get("redirect_uri"))
	}
}

// Clear() on combined storage must expire the cookie (MaxAge -1), not leave an empty one with a
// fresh Max-Age.
func TestSessionClear_ExpiresCookies(t *testing.T) {
	sm, err := NewSessionManager("test-encryption-key-32-characters-long", false, "", "", time.Hour, NewLogger("debug"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	req1 := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw1 := httptest.NewRecorder()
	sd1, err := sm.GetSession(req1)
	if err != nil {
		t.Fatalf("GetSession(write): %v", err)
	}
	_ = sd1.SetAuthenticated(true)
	sd1.SetUserIdentifier("user@example.com")
	sd1.SetAccessToken("some-access-token")
	if err := sd1.Save(req1, rw1); err != nil {
		t.Fatalf("Save: %v", err)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/protected", nil)
	for _, c := range rw1.Result().Cookies() {
		req2.AddCookie(c)
	}
	sd2, err := sm.GetSession(req2)
	if err != nil {
		t.Fatalf("GetSession(reload): %v", err)
	}
	if !sd2.GetAuthenticated() {
		t.Fatal("expected session to reload as authenticated")
	}

	// Combined storage.
	sd2.useCombinedStorage = true

	rw2 := httptest.NewRecorder()
	if err := sd2.Clear(req2, rw2); err != nil {
		t.Fatalf("Clear: %v", err)
	}

	combinedName := sm.combinedChunkCookieName(0)
	now := time.Now()
	var clearCookies []string
	for _, c := range rw2.Result().Cookies() {
		clearCookies = append(clearCookies, c.String())
		if c.Name != combinedName {
			continue
		}
		if (c.MaxAge != 0 && c.MaxAge <= 0) || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			return // combined chunk is properly expired
		}
	}
	t.Fatalf("combined chunk cookie %q not expired after Clear; Set-Cookie set: %v", combinedName, clearCookies)
}

// Auth error responses (JSON and HTML) carry Cache-Control: no-store.
func TestSendErrorResponse_NoStore(t *testing.T) {
	tests := []struct {
		name   string
		accept string
		wantCT string
	}{
		{name: "json", accept: "application/json", wantCT: "application/json"},
		{name: "html", accept: "text/html", wantCT: "text/html"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oidc := &TraefikOidc{logger: NewLogger("debug")}
			req := httptest.NewRequest(http.MethodGet, "/cb", nil)
			req.Header.Set("Accept", tc.accept)
			rw := httptest.NewRecorder()
			oidc.sendErrorResponse(rw, req, "boom", http.StatusUnauthorized)

			if got := rw.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if rw.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rw.Code, http.StatusUnauthorized)
			}
		})
	}
}
