package traefikoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// secIdP is a minimal OIDC provider. Every grant returns a new refresh token
// and never invalidates an earlier one, like an IdP without reuse detection.
type secIdP struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	user      string
	mu        sync.Mutex
	nonce     string
	grants    int
	refreshes int
	ttl       time.Duration
	opaque    bool
	inactive  map[string]bool
	jwksDown  bool
	subjects  bool // introspection names the user
	issued    map[string]int64
	sub       string        // sub claim, when it differs from user
	ahead     time.Duration // how far the provider clock runs ahead
}

func newSecIdP(t *testing.T) *secIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &secIdP{key: key, user: "alice@example.com", ttl: time.Hour, inactive: map[string]bool{}, issued: map[string]int64{}}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := p.srv.URL
		p.mu.Lock()
		defer p.mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token", "jwks_uri": u + "/jwks", "introspection_endpoint": u + "/introspect"})
		case "/jwks":
			if p.jwksDown {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			writeJWKS(t, w, "k", &key.PublicKey)
		case "/introspect":
			_ = r.ParseForm()
			answer := map[string]any{"active": !p.inactive[r.Form.Get("token")]}
			if p.subjects {
				answer["sub"], answer["client_id"] = p.user, "client"
				answer["iat"], answer["exp"] = p.issued[r.Form.Get("token")], time.Now().Add(time.Hour).Unix()
			}
			_ = json.NewEncoder(w).Encode(answer)
		case "/token":
			_ = r.ParseForm()
			p.grants++
			if r.Form.Get("grant_type") == "refresh_token" {
				p.refreshes++
			}
			access := p.tokenLocked(t, "client", time.Now().Add(p.ttl), map[string]any{"scope": "openid"})
			if p.opaque {
				access = fmt.Sprintf("opaque-access-token-%s-%d", randomHex(8), p.grants)
				p.issued[access] = time.Now().Unix()
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  access,
				"id_token":      p.tokenLocked(t, "client", time.Now().Add(p.ttl), map[string]any{"nonce": p.nonce}),
				"refresh_token": fmt.Sprintf("refresh-token-%s-%d", randomHex(8), p.grants),
				"token_type":    "Bearer",
				"expires_in":    int(p.ttl.Seconds()),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func randomHex(n int) string {
	s, err := generateSecureRandomString(n)
	if err != nil {
		panic(err)
	}
	return s
}

func (p *secIdP) tokenLocked(t *testing.T, aud string, exp time.Time, extra map[string]any) string {
	c := map[string]any{
		"iss": p.srv.URL, "aud": aud, "sub": p.user, "email": p.user, "sid": "SID-" + p.user,
		"iat": time.Now().Add(p.ahead).Unix(), "exp": exp.Unix(), "jti": randomHex(16),
	}
	if p.sub != "" {
		c["sub"] = p.sub
	}
	if exp.Before(time.Now()) {
		c["iat"] = exp.Add(-time.Hour).Unix()
	}
	for k, v := range extra {
		c[k] = v
	}
	return signRSAJWTForTest(t, p.key, "k", c)
}

func (p *secIdP) token(t *testing.T, aud string, exp time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenLocked(t, aud, exp, nil)
}

func (p *secIdP) refreshCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refreshes
}

type secPlugin struct {
	*TraefikOidc
	hits *int
}

func newSecPlugin(t *testing.T, p *secIdP, mod func(*Config)) secPlugin {
	t.Helper()
	cfg := CreateConfig()
	cfg.ProviderURL = p.srv.URL
	cfg.ClientID, cfg.ClientSecret, cfg.CallbackURL = "client", "secret", "/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.InsecureSkipVerify = true
	cfg.AllowPrivateIPAddresses = true
	cfg.EnableBackchannelLogout = true
	cfg.BackchannelLogoutURL = "/bclogout"
	if mod != nil {
		mod(cfg)
	}
	hits := new(int)
	var mu sync.Mutex // some tests send requests concurrently
	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		*hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}), cfg, t.Name())
	if err != nil {
		t.Fatal(err)
	}
	pl, ok := h.(*TraefikOidc)
	if !ok {
		t.Fatalf("handler is %T", h)
	}
	t.Cleanup(func() { _ = pl.Close() })
	select {
	case <-pl.initComplete:
	case <-time.After(10 * time.Second):
		t.Fatal("init timeout")
	}
	return secPlugin{TraefikOidc: pl, hits: hits}
}

type secJar map[string]*http.Cookie

func (j secJar) add(r *httptest.ResponseRecorder) {
	for _, c := range r.Result().Cookies() {
		j[c.Name] = c
	}
}

func (j secJar) clone() secJar {
	out := secJar{}
	for k, v := range j {
		out[k] = v
	}
	return out
}

func (s secPlugin) do(method, target string, jar secJar, headers map[string]string) (*httptest.ResponseRecorder, bool) {
	req := httptest.NewRequest(method, "https://app.example.com"+target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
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

var (
	secHTML      = map[string]string{"Accept": "text/html"}
	secSSE       = map[string]string{"Accept": "text/event-stream"}
	secWebSocket = map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}
)

func (s secPlugin) login(t *testing.T, p *secIdP, jar secJar) secJar {
	t.Helper()
	if jar == nil {
		jar = secJar{}
	}
	r, _ := s.do(http.MethodGet, "/app", jar, secHTML)
	jar.add(r)
	loc, err := url.Parse(r.Header().Get("Location"))
	if err != nil || loc.Query().Get("state") == "" {
		t.Fatalf("no authorize redirect: %d %q", r.Code, r.Header().Get("Location"))
	}
	p.mu.Lock()
	p.nonce = loc.Query().Get("nonce")
	p.mu.Unlock()
	r, _ = s.do(http.MethodGet, "/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), jar, secHTML)
	jar.add(r)
	if r.Code != http.StatusFound {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
	return jar
}

// mint stores a session with the given tokens, bypassing the login flow, as a
// session written by an earlier release would be.
func (s secPlugin) mint(t *testing.T, id, access, refresh string, accessExp time.Time) secJar {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	session, err := s.sessionManager.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	if err := session.SetAuthenticated(true); err != nil {
		t.Fatal(err)
	}
	session.SetUserIdentifier("alice@example.com")
	session.SetIDToken(id)
	session.SetAccessToken(access)
	if !accessExp.IsZero() {
		session.SetAccessTokenExpiresAt(access, accessExp.Unix())
	}
	session.SetRefreshToken(refresh)
	rr := httptest.NewRecorder()
	if err := session.Save(req, rr); err != nil {
		t.Fatal(err)
	}
	jar := secJar{}
	jar.add(rr)
	return jar
}

// trustSessionTokens lets a literal TraefikOidc accept fixture tokens, for
// tests about what happens after token verification.
func trustSessionTokens(o *TraefikOidc) *TraefikOidc {
	if o.initComplete == nil {
		o.initComplete = make(chan struct{})
		close(o.initComplete)
	}
	if o.issuerURL == "" {
		o.issuerURL = "https://provider.example.com"
	}
	if o.tokenVerifier == nil {
		o.tokenVerifier = &EnhancedMockTokenVerifier{}
	}
	return o
}

func bearerConfig(c *Config) {
	c.EnableBearerAuth = true
	c.Audience = "client"
}

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func (p *secIdP) accessToken(t *testing.T) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenLocked(t, "client", time.Now().Add(time.Hour), map[string]any{"scope": "api"})
}

// forgedToken is well formed and names kid, but its signature is noise.
func forgedToken(p *secIdP, kid string, n int) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	claims := fmt.Sprintf(`{"iss":%q,"aud":"client","sub":"x","scope":"api","iat":%d,"exp":%d,"jti":"forged-%d"}`,
		p.srv.URL, time.Now().Unix(), time.Now().Add(time.Hour).Unix(), n)
	return enc(`{"alg":"RS256","typ":"JWT","kid":"`+kid+`"}`) + "." + enc(claims) + "." + enc(fmt.Sprintf("signature-%d", n))
}
