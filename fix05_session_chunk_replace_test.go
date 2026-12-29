package traefikoidc

// Replacing a chunked refresh or ID token must not wipe the new chunks. gorilla's Registry.Get
// returns the same cached Session per cookie name within a request, so expiring the old chunks
// after filling the new ones erases the new data: expire first, then fill.

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func randChunkTestToken(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randChunkTestJWT(t *testing.T) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	header := enc([]byte(`{"alg":"RS256","typ":"JWT","kid":"k"}`))
	now := time.Now().Unix()
	payload := enc([]byte(fmt.Sprintf(
		`{"iss":"https://idp","sub":"u","aud":"c","iat":%d,"exp":%d,"pad":"%s"}`,
		now, now+3600, randChunkTestToken(t, 3000),
	)))
	return header + "." + payload + "." + randChunkTestToken(t, 256)
}

// mergeSetCookiesIntoJar applies Set-Cookie headers to jar, dropping expired cookies (MaxAge < 0),
// like a browser.
func mergeSetCookiesIntoJar(jar map[string]*http.Cookie, rr *httptest.ResponseRecorder) {
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(jar, c.Name)
			continue
		}
		jar[c.Name] = c
	}
}

func newRequestWithJarCookies(jar map[string]*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	for _, c := range jar {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	return r
}

// Request 1 stores chunked token A, request 2 replaces it with chunked token B, request 3 must
// read B.
func runChunkedTokenReplaceRegression(
	t *testing.T,
	set func(*SessionData, string),
	get func(*SessionData) string,
	tokA, tokB string,
) {
	t.Helper()
	sm, err := NewSessionManager(strings.Repeat("k", 32), false, "", "", time.Hour, NewLogger("error"))
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	defer sm.Shutdown()

	jar := map[string]*http.Cookie{}

	r1 := newRequestWithJarCookies(jar)
	s1, err := sm.GetSession(r1)
	if err != nil {
		t.Fatalf("GetSession (request 1): %v", err)
	}
	set(s1, tokA)
	rr1 := httptest.NewRecorder()
	if err := s1.Save(r1, rr1); err != nil {
		t.Fatalf("Save (request 1): %v", err)
	}
	s1.returnToPoolSafely()
	mergeSetCookiesIntoJar(jar, rr1)

	r2 := newRequestWithJarCookies(jar)
	s2, err := sm.GetSession(r2)
	if err != nil {
		t.Fatalf("GetSession (request 2): %v", err)
	}
	if got := get(s2); got != tokA {
		t.Fatalf("request 2 must load token A written by request 1 before replacing it: got len=%d, want tokA", len(got))
	}
	set(s2, tokB)
	if got := get(s2); got != tokB {
		t.Fatalf("in-memory read immediately after replacing the chunked token must return the NEW token: got len=%d (isA=%v), want tokB", len(got), got == tokA)
	}
	rr2 := httptest.NewRecorder()
	if err := s2.Save(r2, rr2); err != nil {
		t.Fatalf("Save (request 2): %v", err)
	}
	s2.returnToPoolSafely()
	mergeSetCookiesIntoJar(jar, rr2)

	r3 := newRequestWithJarCookies(jar)
	s3, err := sm.GetSession(r3)
	if err != nil {
		t.Fatalf("GetSession (request 3): %v", err)
	}
	defer s3.returnToPoolSafely()
	got := get(s3)
	if got != tokB {
		t.Fatalf("after replacing a chunked token loaded from cookies: got len=%d (isTokA=%v), want tokB (the user would be silently signed out)", len(got), got == tokA)
	}
}

// A chunked refresh token loaded from cookies can be replaced.
func TestSessionData_SetRefreshToken_ReplacesChunkedTokenLoadedFromCookies(t *testing.T) {
	tokA := randChunkTestToken(t, 4500)
	tokB := randChunkTestToken(t, 4500)
	runChunkedTokenReplaceRegression(
		t,
		func(s *SessionData, v string) { s.SetRefreshToken(v) },
		func(s *SessionData) string { return s.GetRefreshToken() },
		tokA, tokB,
	)
}

// The same for SetIDToken, which needs a JWT-shaped value.
func TestSessionData_SetIDToken_ReplacesChunkedTokenLoadedFromCookies(t *testing.T) {
	tokA := randChunkTestJWT(t)
	tokB := randChunkTestJWT(t)
	runChunkedTokenReplaceRegression(
		t,
		func(s *SessionData, v string) { s.SetIDToken(v) },
		func(s *SessionData) string { return s.GetIDToken() },
		tokA, tokB,
	)
}

// Control: the same for SetAccessToken.
func TestSessionData_SetAccessToken_ReplacesChunkedTokenLoadedFromCookies(t *testing.T) {
	tokA := randChunkTestToken(t, 4500)
	tokB := randChunkTestToken(t, 4500)
	runChunkedTokenReplaceRegression(
		t,
		func(s *SessionData, v string) { s.SetAccessToken(v) },
		func(s *SessionData) string { return s.GetAccessToken() },
		tokA, tokB,
	)
}
