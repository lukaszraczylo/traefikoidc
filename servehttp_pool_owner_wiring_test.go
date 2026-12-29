package traefikoidc

// A request that clears an invalidated session and re-authenticates must release only the session
// it owns (returnToPoolIfOwner in ServeHTTP), not one a concurrent request claimed after Clear.
//
// The sessionClearReleaseHook claims the freed object for a simulated owner and swaps in an empty
// pool, so request A's reacquire gets a different SessionData: sync.Pool reuse order is
// unspecified.
//
// gorilla caches the decoded session on the request, so request A's new SessionData shares
// mainSession with the stolen one. Detect corruption only through fields on SessionData (inUse,
// ownerGeneration).
import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestServeHTTP_InvalidatedSessionReacquireDoesNotStealConcurrentSession(t *testing.T) {
	sessionManager := createTestSessionManager(t)

	invalidationCache := NewCache()
	defer invalidationCache.Close()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	idTokenA, err := createTestJWT(key, "RS256", "test-key-id", map[string]interface{}{"sub": "userA"})
	if err != nil {
		t.Fatalf("craft id token: %v", err)
	}
	accessTokenA, err := createTestJWT(key, "RS256", "test-key-id", map[string]interface{}{"sub": "userA"})
	if err != nil {
		t.Fatalf("craft access token: %v", err)
	}

	tokenCache := NewTokenCache()
	defer tokenCache.Close()
	// verifyToken accepts any token: validateTokenExpiryRS reading cached unexpired claims decides
	// "authenticated".
	tokenCache.Set(accessTokenA, map[string]interface{}{"exp": float64(time.Now().Add(time.Hour).Unix())}, time.Hour)

	oidc := newTestOIDC(t, func(o *TraefikOidc) {
		o.sessionManager = sessionManager
		o.enableBackchannelLogout = true
		o.sessionInvalidationCache = invalidationCache
		o.tokenVerifier = &EnhancedMockTokenVerifier{Err: nil}
		o.tokenCache = tokenCache
	})

	// the invalidated user's session
	reqA := httptest.NewRequest(http.MethodGet, "/protected", nil)
	sessionA, err := sessionManager.GetSession(reqA)
	if err != nil {
		t.Fatalf("GetSession (request A): %v", err)
	}
	sessionA.SetUserIdentifier("userA")
	if err := sessionA.SetAuthenticated(true); err != nil {
		t.Fatalf("authenticate session A: %v", err)
	}
	sessionA.SetIDToken(idTokenA)
	sessionA.SetAccessToken(accessTokenA)
	// created_at in the past, so the invalidation at now is at or after it.
	sessionA.mainSession.Values["created_at"] = time.Now().Add(-time.Hour).Unix()
	recA := httptest.NewRecorder()
	if err := sessionA.Save(reqA, recA); err != nil {
		t.Fatalf("save session A: %v", err)
	}
	for _, c := range recA.Result().Cookies() {
		reqA.AddCookie(c)
	}

	if err := oidc.invalidateSession("", "userA"); err != nil {
		t.Fatalf("invalidateSession: %v", err)
	}

	// The hook runs on request A's goroutine right after Clear: it claims the freed object, swaps
	// the pool, then blocks until released.
	released := make(chan struct{})
	proceedA := make(chan struct{})
	var stolen *SessionData
	var stolenGen uint64
	sessionClearReleaseHook = func(freed *SessionData) {
		stolenGen = freed.generation.Add(1)
		freed.sessionOwner.Store(stolenGen)
		freed.inUse.Store(true)
		stolen = freed

		sessionManager.sessionPool = sync.Pool{New: sessionManager.sessionPool.New}

		close(released)
		<-proceedA
	}
	defer func() { sessionClearReleaseHook = nil }()

	rwA := httptest.NewRecorder()
	doneA := make(chan struct{})
	go func() {
		oidc.ServeHTTP(rwA, reqA)
		close(doneA)
	}()

	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for request A's Clear() to release its session")
	}

	// Let request A finish, including ServeHTTP's deferred return.
	close(proceedA)
	select {
	case <-doneA:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ServeHTTP (request A) to return")
	}

	// Request A has returned, so no synchronization is needed. A wrong release flips inUse to
	// false but keeps the generation, so inUse is the discriminator.
	if !stolen.inUse.Load() {
		t.Fatalf("request A's deferred pool-return released a concurrently-claimed session (generation %d): inUse=false, want true",
			stolen.ownerGeneration())
	}
	if stolen.ownerGeneration() != stolenGen {
		t.Fatalf("concurrently-claimed session's generation changed unexpectedly: got %d, want %d", stolen.ownerGeneration(), stolenGen)
	}

	stolen.ReturnToPool()
}
