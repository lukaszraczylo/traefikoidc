package traefikoidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A serializing backend returns the invalidation time as float64, which must still invalidate.
func TestSessionInvalidationReadsFloat64FromSerializingBackend(t *testing.T) {
	oidc := &TraefikOidc{
		logger:                   NewLogger("error"),
		sessionInvalidationCache: &mockCacheInterface{data: map[string]interface{}{}},
	}
	sid, sub := "session-123", "subject-9"
	now := time.Now()
	cache := oidc.sessionInvalidationCache
	// Redis returns float64.
	cache.Set(oidc.buildSessionInvalidationKey("sid", sid), float64(now.Unix()), time.Hour)

	// By sid: created before invalidation.
	if !oidc.isSessionInvalidated(sid, "", now.Add(-time.Minute)) {
		t.Fatalf("expected session to be invalidated when cache returns float64 (Redis)")
	}

	// By subject too.
	cache.Set(oidc.buildSessionInvalidationKey("sub", sub), float64(now.Unix()), time.Hour)
	if !oidc.isSessionInvalidated("", sub, now.Add(-time.Minute)) {
		t.Fatalf("expected subject to be invalidated when cache returns float64 (Redis)")
	}
}

// sessionInvalidationTime accepts int64, float64 and json.Number.
func TestSessionInvalidationTimeAcceptsAllBackendTypes(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name   string
		val    interface{}
		want   int64
		wantOK bool
	}{
		{"int64 (local backend)", now, now, true},
		{"float64 (redis round-trip)", float64(now), now, true},
		{"json.Number", json.Number("1234567890"), 1234567890, true},
		{"unsupported type", "not-a-timestamp", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sessionInvalidationTime(tc.val)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if tc.wantOK && got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

// A null group claim is an empty list, so role authorization still works.
func TestNullGroupClaimStillAllowsRoleAuth(t *testing.T) {
	oidc := &TraefikOidc{
		next:                  http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger:                NewLogger("error"),
		groupClaimName:        "groups",
		roleClaimName:         "roles",
		allowedRolesAndGroups: map[string]struct{}{"admin": {}},
		minimalHeaders:        false, // minimalHeaders drops X-User-Roles, so keep it off.
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	// groups is null, the allowed value is in roles
	p := &principal{Identifier: "u", Claims: map[string]interface{}{"sub": "s", "groups": nil, "roles": []string{"admin"}}}
	oidc.forwardAuthorized(rw, req, p)

	if rw.Code == http.StatusForbidden {
		t.Fatalf("null group claim caused a 403 despite an allowed role")
	}
	if got := req.Header.Get("X-User-Roles"); got != "admin" {
		t.Fatalf("expected X-User-Roles set to allowed role, got %q", got)
	}
}

// A malformed claim does not suppress the valid sibling header.
func TestMalformedGroupDoesNotDropValidRoleHeader(t *testing.T) {
	oidc := &TraefikOidc{
		next:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger:         NewLogger("error"),
		groupClaimName: "groups",
		roleClaimName:  "roles",
		minimalHeaders: false, // minimalHeaders drops X-User-Roles, so keep it off.
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	// groups is numeric, roles valid
	p := &principal{Identifier: "u", Claims: map[string]interface{}{"sub": "s", "groups": float64(7), "roles": []string{"editor"}}}
	oidc.forwardAuthorized(rw, req, p)

	if got := req.Header.Get("X-User-Roles"); got != "editor" {
		t.Fatalf("malformed groups claim dropped the valid roles header: got %q", got)
	}
}

// The per-IP 429 reports the remaining penalty, not the full one.
func TestWriteBearerErrorReportsActualRetryAfter(t *testing.T) {
	oidc := &TraefikOidc{bearerFailurePenalty: 60 * time.Second}
	actual := 5 * time.Second
	err := newBearerError(bearerErrThrottled, "ip in penalty box")
	err.retryAfter = actual

	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	oidc.writeBearerError(rw, req, err)

	if got := rw.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("want Retry-After to reflect actual remaining penalty (5), got %q", got)
	}
	if rw.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", rw.Code)
	}
}

// A port in r.Host must not defeat the bounding of the cookie Domain to the serving host.
func TestEnhanceSessionSecurity_StripPortBeforeSubdomainBound(t *testing.T) {
	sm := createTestSessionManager(t)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com:8080/", nil)
	req.Host = "app.example.com:8080"
	req.Header.Set("X-Forwarded-Host", "example.com") // strict parent
	opts := sm.EnhanceSessionSecurity(nil, req)
	if opts.Domain != "app.example.com" {
		t.Fatalf("want Domain stayed bounded to serving host app.example.com, got %q", opts.Domain)
	}
}
