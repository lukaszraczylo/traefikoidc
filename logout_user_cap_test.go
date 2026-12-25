package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func (s secPlugin) sessionTokens(t *testing.T, jar secJar) (access, id, refresh string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	for _, c := range jar {
		if c.MaxAge >= 0 && c.Value != "" {
			req.AddCookie(c)
		}
	}
	session, err := s.sessionManager.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	return session.GetAccessToken(), session.GetIDToken(), session.GetRefreshToken()
}

func (p *secIdP) setUser(user string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user = user
}

// One user's logouts must not fill the revocation stores, and every login that
// user ended must stay ended.
func TestOneUserCannotFillTheRevocationStores(t *testing.T) {
	for _, opaque := range []bool{false, true} {
		name := "JWT access tokens"
		if opaque {
			name = "opaque access tokens"
		}
		t.Run(name, func(t *testing.T) {
			ResetUniversalCacheManagerForTesting()
			t.Cleanup(ResetUniversalCacheManagerForTesting)
			p := newSecIdP(t)
			p.opaque, p.subjects = opaque, opaque
			s := newSecPlugin(t, p, func(c *Config) {
				bearerConfig(c)
				c.RateLimit = 100000
				c.AllowOpaqueTokens = opaque
				c.RequireTokenIntrospection = opaque
			})
			p.setUser("bob@example.com")
			bystander := s.login(t, p, nil)
			p.setUser("alice@example.com")

			const logouts = 2 * maxLogoutsPerUser
			GetUniversalCacheManager(nil).GetBlacklistCache().SetMaxSize(6 * maxLogoutsPerUser)
			GetUniversalCacheManager(nil).GetSessionInvalidationCache().SetMaxSize(maxLogoutsPerUser + 50)
			var stolen []secJar
			var tokens []string
			for i := 0; i < logouts; i++ {
				if i == logouts-1 {
					// A login in the second of a capped logout is refused.
					time.Sleep(1100 * time.Millisecond)
				}
				jar := s.login(t, p, nil)
				if i == 0 || i == maxLogoutsPerUser || i == logouts-1 {
					access, _, _ := s.sessionTokens(t, jar)
					if r, hit := s.do(http.MethodGet, "/api", nil, bearer(access)); !hit {
						t.Fatalf("bearer before logout %d: %d", i, r.Code)
					}
					stolen, tokens = append(stolen, jar.clone()), append(tokens, access)
				}
				s.do(http.MethodGet, s.logoutURLPath, jar, secHTML)
			}

			if floor := s.revocationFloor(); floor != 0 {
				t.Fatal("one user filled a revocation store")
			}
			for i := range stolen {
				assertLoggedOut(t, s, p, stolen[i])
				if r, hit := s.do(http.MethodGet, "/api", nil, bearer(tokens[i])); hit {
					t.Errorf("revoked bearer %d accepted: %d", i, r.Code)
				}
			}
			if r, hit := s.do(http.MethodGet, "/app", bystander.clone(), secHTML); !hit {
				t.Errorf("another user signed out: %d", r.Code)
			}

			time.Sleep(1100 * time.Millisecond)
			again := s.login(t, p, nil)
			if r, hit := s.do(http.MethodGet, "/app", again.clone(), secHTML); !hit {
				t.Errorf("new login refused: %d", r.Code)
			}
			// A logout with an ended session must not end the newer login.
			s.do(http.MethodGet, s.logoutURLPath, stolen[2].clone(), secHTML)
			if r, hit := s.do(http.MethodGet, "/app", again, secHTML); !hit {
				t.Errorf("newer login ended by an old cookie: %d", r.Code)
			}
		})
	}
}

// A JWT revocation is one record for the signed content and one for the jti.
func TestJWTRevocationWritesNoRawTokenRecord(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	token := p.accessToken(t)
	s.RevokeToken(token)
	if _, ok := s.tokenBlacklist.Get(token); ok {
		t.Error("raw token record written for a JWT")
	}
	if !s.isTokenBlacklisted(token) {
		t.Error("revoked JWT accepted")
	}
	s.RevokeToken("opaque-token")
	if !s.isTokenBlacklisted("opaque-token") {
		t.Error("revoked opaque token accepted")
	}
}

// Above the cap, a bearer token that shows no sub keeps its own record.
func TestCappedLogoutRecordsABearerTokenWithoutSub(t *testing.T) {
	ResetUniversalCacheManagerForTesting()
	t.Cleanup(ResetUniversalCacheManagerForTesting)
	p := newSecIdP(t)
	s := newSecPlugin(t, p, bearerConfig)
	cache, ok := s.sessionInvalidationCache.(logoutCounter)
	if !ok {
		t.Fatal("no logout counter")
	}
	const user = "alice@example.com"
	for i := 0; i < maxLogoutsPerUser; i++ {
		cache.AdmitLogout(user, randomHex(8), time.Hour)
	}
	session, err := s.sessionManager.GetSession(httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	session.SetUserIdentifier(user)
	p.mu.Lock()
	withSub := p.tokenLocked(t, "client", time.Now().Add(time.Hour), map[string]any{"scope": "api"})
	noSub := p.tokenLocked(t, "client", time.Now().Add(time.Hour), map[string]any{"scope": "api", "sub": ""})
	p.mu.Unlock()

	s.recordLogout(session, []string{noSub, withSub})

	if !s.isTokenBlacklisted(noSub) {
		t.Error("token without sub has no record")
	}
	if s.isTokenBlacklisted(withSub) {
		t.Error("token with sub took its own record above the cap")
	}
	if s.userCutoff("sub", user) == 0 || s.userCutoff("id", user) == 0 {
		t.Error("cutoff not set")
	}
}
