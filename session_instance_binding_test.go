package traefikoidc

import (
	"net/http"
	"testing"
	"time"
)

func TestSessionBoundToInstanceSetup(t *testing.T) {
	cases := []struct {
		name   string
		mod    func(*Config)
		shared bool
	}{
		{name: "identical setup", shared: true},
		{name: "different access rules only", mod: func(c *Config) { c.AllowedUserDomains = []string{"example.com"} }, shared: true},
		{name: "different user identifier claim", mod: func(c *Config) { c.UserIdentifierClaim = "sub" }},
		{name: "different client id with same audience", mod: func(c *Config) { c.ClientID, c.Audience = "other-client", "client" }},
		{name: "different audience", mod: func(c *Config) { c.Audience = "other-api" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newSecIdP(t)
			a := newSecPlugin(t, p, nil)
			b := newSecPlugin(t, p, func(cfg *Config) {
				cfg.TMBSessionURL = "/tmb/session"
				if c.mod != nil {
					c.mod(cfg)
				}
			})
			jar := a.login(t, p, nil)
			want := http.StatusUnauthorized
			if c.shared {
				want = http.StatusOK
			}
			assertStreams(t, b, jar, want)
			if r, hit := b.do(http.MethodGet, "/app", jar.clone(), secHTML); hit != c.shared {
				t.Errorf("navigation: status=%d backend=%v", r.Code, hit)
			}
			if r, _ := b.do(http.MethodGet, "/tmb/session", jar.clone(), nil); r.Code != want {
				t.Errorf("token endpoint: status=%d, want %d", r.Code, want)
			}
		})
	}
}

// Another provider must never receive this session's refresh token.
func TestForeignSessionIsNotRefreshed(t *testing.T) {
	pa, pb := newSecIdP(t), newSecIdP(t)
	pa.ttl = 30 * time.Second
	a := newSecPlugin(t, pa, nil)
	b := newSecPlugin(t, pb, func(c *Config) {
		c.StreamingRefresh = true
		c.TMBSessionURL = "/tmb/session"
	})
	jar := a.login(t, pa, nil)

	if r, hit := b.do(http.MethodGet, "/app", jar.clone(), secHTML); hit || r.Code != http.StatusFound {
		t.Errorf("navigation: status=%d backend=%v", r.Code, hit)
	}
	assertStreams(t, b, jar, http.StatusUnauthorized)
	b.do(http.MethodPost, "/tmb/session", jar.clone(), nil)
	if n := pb.refreshCount(); n != 0 {
		t.Errorf("the other provider received %d refresh grants", n)
	}
	if r, hit := a.do(http.MethodGet, "/app", jar.clone(), secSSE); !hit {
		t.Errorf("home instance: status=%d", r.Code)
	}
}

// Sessions written by an earlier release carry no instance context.
func TestSessionWithoutContextUsesTokenChecks(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	valid := time.Now().Add(time.Hour)
	jar := s.mint(t, p.token(t, "client", valid), p.token(t, "client", valid), "", valid)
	assertStreams(t, s, jar, http.StatusOK)
	if r, hit := s.do(http.MethodGet, "/app", jar, secHTML); !hit {
		t.Errorf("navigation: status=%d", r.Code)
	}
}
