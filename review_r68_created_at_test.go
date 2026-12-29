package traefikoidc

import (
	"net/http/httptest"
	"testing"
	"time"
)

// A refresh must not reset created_at, or the absolute session max age slides forever.
func TestSession_RefreshDoesNotResetCreatedAt(t *testing.T) {
	sessionManager := createTestSessionManager(t)
	req := httptest.NewRequest("GET", "/", nil)

	session, err := sessionManager.GetSession(req)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	session.SetUserIdentifier("user@example.com")
	if err := session.SetAuthenticated(true); err != nil {
		t.Fatalf("initial login: %v", err)
	}

	// Created 2h ago, within the 24h maximum.
	oldCreated := time.Now().Add(-2 * time.Hour).Unix()
	session.mainSession.Values["created_at"] = oldCreated

	// As the refresh path does.
	if err := session.SetAuthenticated(true); err != nil {
		t.Fatalf("refresh SetAuthenticated: %v", err)
	}

	got, ok := session.mainSession.Values["created_at"].(int64)
	if !ok {
		t.Fatalf("created_at missing or not int64")
	}
	if got != oldCreated {
		t.Fatalf("refresh advanced created_at: got %d, want %d (old anchor must be preserved)", got, oldCreated)
	}
}
