package traefikoidc

import (
	"strings"
	"testing"

	"github.com/gorilla/sessions"
)

func TestDetectSessionTampering(t *testing.T) {
	sm, err := NewSessionManager("test-encryption-key-32-characters", false, "", "", 0, NewLogger("error"))
	if err != nil {
		t.Fatalf("new session manager: %v", err)
	}
	if err := sm.detectSessionTampering(&SessionData{}); err == nil {
		t.Error("nil main session must be rejected")
	}
	for name, value := range map[string]string{
		"path traversal":   "../../../etc/passwd",
		"script injection": "<script>alert('xss')</script>",
		"oversized value":  strings.Repeat("a", 15000),
	} {
		sd := CreateMockSessionData()
		sd.mainSession = sessions.NewSession(nil, "main")
		sd.mainSession.Values["v"] = value
		if err := sm.detectSessionTampering(sd); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

func TestSessionManagerCleanup_DoesNotPanic(t *testing.T) {
	sm, err := NewSessionManager("test-encryption-key-32-characters", false, "", "", 0, NewLogger("error"))
	if err != nil {
		t.Fatalf("new session manager: %v", err)
	}
	sm.performCleanupCycle()
	sm.cleanupSessionPool()
}
