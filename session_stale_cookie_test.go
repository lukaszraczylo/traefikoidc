package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// undecodable stands for a cookie sealed with another key.
const undecodable = "c3RhbGUtY29va2llLXZhbHVl"

func staleCookies(names ...string) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(names))
	for _, n := range names {
		out = append(out, &http.Cookie{Name: defaultCookiePrefix + n, Value: undecodable})
	}
	return out
}

// send puts first ahead of the jar, as a browser orders an older cookie of
// another scope.
func (s secPlugin) send(target string, first []*http.Cookie, jar secJar) (*httptest.ResponseRecorder, bool) {
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+target, nil)
	req.Header.Set("Accept", "text/html")
	for _, c := range first {
		req.AddCookie(c)
	}
	for _, c := range jar {
		if c.MaxAge >= 0 && c.Value != "" {
			req.AddCookie(c)
		}
	}
	rr := httptest.NewRecorder()
	before := *s.hits
	s.ServeHTTP(rr, req)
	return rr, *s.hits > before
}

// loginBehind logs in while the browser keeps sending first, which no
// Set-Cookie of this plugin replaces.
func (s secPlugin) loginBehind(t *testing.T, p *secIdP, first []*http.Cookie) secJar {
	t.Helper()
	jar := secJar{}
	r, _ := s.send("/app", first, jar)
	jar.add(r)
	loc, err := url.Parse(r.Header().Get("Location"))
	if err != nil || loc.Query().Get("state") == "" {
		t.Fatalf("no authorize redirect: %d %q", r.Code, r.Header().Get("Location"))
	}
	p.mu.Lock()
	p.nonce = loc.Query().Get("nonce")
	p.mu.Unlock()
	r, _ = s.send("/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), first, jar)
	jar.add(r)
	if r.Code != http.StatusFound {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
	return jar
}

func TestStaleCookiesDoNotBlockLogin(t *testing.T) {
	cases := map[string][]string{
		"combined chunks": {"s_0", "s_1"},
		"legacy cookies":  {"m", "a", "r", "id"},
		"legacy chunks":   {"a_0", "r_0", "id_0"},
		"every cookie":    {"m", "a", "r", "id", "a_0", "r_0", "id_0", "s_0", "s_1"},
	}
	for name, stale := range cases {
		t.Run(name, func(t *testing.T) {
			p := newSecIdP(t)
			s := newSecPlugin(t, p, nil)
			jar := secJar{}
			for _, c := range staleCookies(stale...) {
				jar[c.Name] = c
			}
			jar = s.login(t, p, jar)
			if _, ok := s.send("/app", nil, jar); !ok {
				t.Fatal("session rejected after login")
			}
		})
	}
}

func TestStaleDuplicateDoesNotShadowValidCookie(t *testing.T) {
	for _, names := range [][]string{{"s_0"}, {"m"}, {"m", "a", "r", "id", "s_0", "s_1"}} {
		t.Run(strings.Join(names, " "), func(t *testing.T) {
			p := newSecIdP(t)
			s := newSecPlugin(t, p, nil)
			jar := s.loginBehind(t, p, staleCookies(names...))
			if _, ok := s.send("/app", staleCookies(names...), jar); !ok {
				t.Fatal("session rejected behind a stale duplicate")
			}
		})
	}
}

func TestUndecodableCookiesAreNeverTrusted(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	all := staleCookies("m", "a", "r", "id", "s_0", "s_0")
	if _, ok := s.send("/app", all, secJar{}); ok {
		t.Fatal("stale cookies reached the backend")
	}
	for _, names := range [][]string{{"s_0", "s_0"}, {"m", "a", "r", "id"}} {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
		for _, c := range staleCookies(names...) {
			req.AddCookie(c)
		}
		session, err := s.sessionManager.GetSession(req)
		if err != nil {
			continue
		}
		if session.GetAuthenticated() || session.GetAccessToken() != "" || session.GetUserIdentifier() != "" {
			t.Errorf("undecodable cookies %v produced session data", names)
		}
		session.returnToPoolSafely()
	}
}

func TestDuplicateFilterKeepsOtherCookies(t *testing.T) {
	sm := createTestSessionManager(t)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	session, err := sm.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	session.SetUserIdentifier("alice@example.com")
	rr := httptest.NewRecorder()
	if err := session.Save(req, rr); err != nil {
		t.Fatal(err)
	}
	session.returnToPoolSafely()

	name := sm.mainCookieName()
	var valid string
	for _, c := range rr.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 {
			valid = name + "=" + c.Value
		}
	}
	if valid == "" {
		s0 := rr.Result().Cookies()[0]
		name, valid = s0.Name, s0.Name+"="+s0.Value
	}
	const other = `app="a b"; theme=dark`
	req = httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	req.Header.Set("Cookie", other+"; "+name+"="+undecodable+"; "+valid)
	session, err = sm.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	if got := session.GetUserIdentifier(); got != "alice@example.com" {
		t.Errorf("user = %q", got)
	}
	if got := req.Header.Get("Cookie"); got != other+"; "+valid {
		t.Errorf("Cookie header = %.80q", got)
	}
}

func TestStaleChunkCookiesAreOverwritten(t *testing.T) {
	sm := createTestSessionManager(t)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	var names []string
	for _, base := range []string{"a_", "r_", "id_"} {
		for i := 0; i < 2; i++ {
			names = append(names, base+strconv.Itoa(i))
		}
	}
	for _, c := range staleCookies(names...) {
		req.AddCookie(c)
	}
	session, err := sm.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()

	random := func() string {
		v, err := generateSecureRandomString(3000)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	session.SetAccessToken(random())
	session.SetRefreshToken(random())
	session.SetIDToken("eyJhbGciOiJSUzI1NiJ9." + random() + "." + random())
	session.useCombinedStorage = false
	rr := httptest.NewRecorder()
	if err := session.Save(req, rr); err != nil {
		t.Fatal(err)
	}
	written := map[string]bool{}
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge >= 0 && !strings.Contains(c.Value, undecodable) {
			written[c.Name] = true
		}
	}
	for _, n := range names {
		if !written[defaultCookiePrefix+n] {
			t.Errorf("cookie %s not overwritten", n)
		}
	}
}

func TestJunkChunkCookiesDoNotAmplifyResponse(t *testing.T) {
	sm := createTestSessionManager(t)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	var names []string
	for _, base := range []string{"a_", "r_", "id_", "s_"} {
		for i := 0; i < 50; i++ {
			names = append(names, base+strconv.Itoa(i))
		}
	}
	mains := []string{"a", "r", "id"}
	session, err := sm.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	session.SetUserIdentifier("alice@example.com")
	session.useCombinedStorage = true
	junk := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	for _, c := range staleCookies(append(names, mains...)...) {
		junk.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	if err := session.Save(junk, rr); err != nil {
		t.Fatal(err)
	}

	expired := map[string]bool{}
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge < 0 {
			expired[c.Name] = true
		}
	}
	for _, n := range names {
		if expired[defaultCookiePrefix+n] {
			t.Errorf("junk chunk cookie %s expired", n)
		}
	}
	for _, n := range mains {
		if !expired[defaultCookiePrefix+n] {
			t.Errorf("stale cookie %s not expired", n)
		}
	}
}
