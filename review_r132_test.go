package traefikoidc

// saveCombined reads token fields under sessionMutex.RLock. Run with -race.

import (
	"sync"
	"testing"

	"net/http/httptest"

	"github.com/gorilla/sessions"
)

func TestSaveCombined_NoDataRaceWithConcurrentSet(t *testing.T) {
	sm := createTestSessionManager(t)
	req := httptest.NewRequest("GET", "/", nil)
	sd, err := sm.GetSession(req)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	sd.useCombinedStorage = true

	options := &sessions.Options{Path: "/", MaxAge: 86400, HttpOnly: true, Secure: true}

	// SetAccessToken needs at least 20 characters.
	sd.SetAccessToken("aaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	sd.refreshSession.Values["token"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// One reader calls saveCombined while writers call SetAccessToken.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rw := httptest.NewRecorder()
		for j := 0; j < 500; j++ {
			_ = sd.saveCombined(req, rw, options) // cookie-write errors are irrelevant here
		}
	}()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				sd.SetAccessToken("tok-%d-%d-abcdefghijklmnopqrstuvwxyz")
			}
		}(i)
	}
	wg.Wait()
}
