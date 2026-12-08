package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const penaltyBoxSource = "10.0.0.5:1234"

func penaltyBoxRequest(token, remote string) *http.Request {
	req := httptest.NewRequest("GET", "/api/work", nil)
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

// tripPenaltyBox sends forged bearers from remote until the source is boxed.
func tripPenaltyBox(t *testing.T, oidc *TraefikOidc, remote string, threshold int) {
	t.Helper()
	for i := 0; i < threshold; i++ {
		rw := httptest.NewRecorder()
		oidc.ServeHTTP(rw, penaltyBoxRequest("forged-not-a-jwt", remote))
		if rw.Code != http.StatusUnauthorized {
			t.Fatalf("trip %d: status=%d, want 401", i, rw.Code)
		}
	}
	if blocked, _ := oidc.bearerFailureTracker.blocked(limiterKey("10.0.0.5")); !blocked {
		t.Fatalf("source not boxed after %d failures", threshold)
	}
}

func TestBearerPenaltyBox_CachedVerdictAdmitted(t *testing.T) {
	t.Parallel()
	var nextCalls atomic.Int32
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	oidc := makeBearerOIDC(t, next)
	t.Cleanup(func() { oidc.tokenCache.Close() })
	oidc.tokenBlacklist = NewCache()
	t.Cleanup(func() { oidc.tokenBlacklist.Close() })
	oidc.bearerFailureTracker = newBearerFailureTracker(3, 60*time.Second, 60*time.Second)

	goodClaims := defaultBearerClaims()
	goodClaims["jti"] = "good-jti"
	good := makeBearerJWT(t, defaultBearerHeader(), goodClaims)
	seedVerified(t, oidc, good, goodClaims)

	badClaims := defaultBearerClaims()
	badClaims["jti"] = "revoked-jti"
	revoked := makeBearerJWT(t, defaultBearerHeader(), badClaims)
	seedVerified(t, oidc, revoked, badClaims)
	oidc.tokenBlacklist.Set("revoked-jti", true, time.Hour)

	uncachedClaims := defaultBearerClaims()
	uncachedClaims["jti"] = "uncached-jti"
	uncached := makeBearerJWT(t, defaultBearerHeader(), uncachedClaims)

	tripPenaltyBox(t, oidc, penaltyBoxSource, 3)
	_, untilBefore := oidc.bearerFailureTracker.blocked(limiterKey("10.0.0.5"))

	tests := []struct {
		name     string
		token    string
		remote   string
		wantCode int
		wantNext int32
	}{
		{"cached valid token from boxed source passes", good, penaltyBoxSource, http.StatusOK, 1},
		{"uncached valid-looking token from boxed source is throttled", uncached, penaltyBoxSource, http.StatusTooManyRequests, 0},
		{"forged token from boxed source is throttled", "forged-not-a-jwt", penaltyBoxSource, http.StatusTooManyRequests, 0},
		{"blacklisted cached token from boxed source is rejected", revoked, penaltyBoxSource, http.StatusUnauthorized, 0},
		{"cached token from other source passes", good, "10.9.9.9:1", http.StatusOK, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nextCalls.Store(0)
			rw := httptest.NewRecorder()
			oidc.ServeHTTP(rw, penaltyBoxRequest(tc.token, tc.remote))
			if rw.Code != tc.wantCode {
				t.Fatalf("status=%d, want %d (body %q)", rw.Code, tc.wantCode, rw.Body.String())
			}
			if got := nextCalls.Load(); got != tc.wantNext {
				t.Fatalf("next calls=%d, want %d", got, tc.wantNext)
			}
		})
	}

	blocked, untilAfter := oidc.bearerFailureTracker.blocked(limiterKey("10.0.0.5"))
	if !blocked {
		t.Fatal("admitted request cleared the penalty")
	}
	if untilAfter > untilBefore {
		t.Fatalf("penalty extended: remaining %v -> %v", untilBefore, untilAfter)
	}
}
