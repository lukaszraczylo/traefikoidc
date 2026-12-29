package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The pooled token client is shared by all users, so it must have no cookie jar: an IdP Set-Cookie
// from one user's exchange would be replayed on another's.
func TestPooledTokenClient_DoesNotShareCookieJarAcrossRequests(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			// IdP session cookie on user A's exchange.
			http.SetCookie(w, &http.Cookie{Name: "idp_sess", Value: "alice"})
			w.WriteHeader(http.StatusOK)
			return
		}
		// User B's request must not carry it.
		if c, err := r.Cookie("idp_sess"); err == nil {
			t.Errorf("request %d carried leaked cookie idp_sess=%s from an earlier request", requests, c.Value)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := CreatePooledHTTPClient(TokenHTTPClientConfig())

	resp1, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request 1: %v", err)
	}
	resp1.Body.Close()

	// User B, same pooled client and host.
	resp2, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request 2: %v", err)
	}
	resp2.Body.Close()

	if requests != 2 {
		t.Fatalf("want 2 requests reaching the server, got %d", requests)
	}
}
