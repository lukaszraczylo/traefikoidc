package traefikoidc

import (
	"net/http"
	"testing"
)

// A page on another site must not log a user out.
func TestCrossSiteRequestDoesNotLogOut(t *testing.T) {
	cases := []struct {
		name, site string
		loggedOut  bool
	}{
		{"cross-site", "cross-site", false},
		{"same origin", "same-origin", true},
		{"same site", "same-site", true},
		{"typed address or bookmark", "none", true},
		{"no header", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newSecIdP(t)
			s := newSecPlugin(t, p, nil)
			jar := s.login(t, p, nil)
			headers := map[string]string{"Accept": "text/html"}
			if c.site != "" {
				headers["Sec-Fetch-Site"] = c.site
			}
			r, _ := s.do(http.MethodGet, s.logoutURLPath, jar.clone(), headers)
			if !c.loggedOut && (r.Code != http.StatusForbidden || len(r.Result().Cookies()) != 0) {
				t.Errorf("status=%d cookies=%d, want 403 and none", r.Code, len(r.Result().Cookies()))
			}
			_, hit := s.do(http.MethodGet, "/app", jar.clone(), secHTML)
			if hit == c.loggedOut {
				t.Errorf("old cookie reaches backend=%v after %s logout request", hit, c.name)
			}
		})
	}
}
