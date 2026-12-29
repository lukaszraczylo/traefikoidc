package traefikoidc

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Only a 200 introspection response with active=false may reject a token (RFC 7662 2.2). 401/403
// means the plugin's own credentials failed: introspection unavailable. 408 and 429 are transient.
// This holds on bearer and session paths.

// introspectionStatusServer answers every request with status and an empty body.
func introspectionStatusServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
}

// Bearer path: revocation re-check after JWT verification (introspectOnBearerPath).

func TestIntrospectionStatus_BearerPath_401MapsToUnavailable(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusUnauthorized)
	defer ts.Close()

	tObj := &TraefikOidc{
		logger:           newNoOpLogger(),
		introspectionURL: ts.URL,
		httpClient:       ts.Client(),
		clientID:         "test-client",
		clientSecret:     "test-secret",
	}
	bErr := tObj.introspectOnBearerPath("tok")
	if bErr == nil {
		t.Fatal("expected rejection")
	}
	if bErr.kind != bearerErrIntrospectionUnavailable {
		t.Fatalf("a 401 from the introspection endpoint (our own credentials rejected) must map to bearerErrIntrospectionUnavailable, got kind=%v reason=%q", bErr.kind, bErr.reason)
	}
}

func TestIntrospectionStatus_BearerPath_429MapsToUnavailable(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusTooManyRequests)
	defer ts.Close()

	tObj := &TraefikOidc{
		logger:           newNoOpLogger(),
		introspectionURL: ts.URL,
		httpClient:       ts.Client(),
		clientID:         "test-client",
		clientSecret:     "test-secret",
	}
	bErr := tObj.introspectOnBearerPath("tok")
	if bErr == nil {
		t.Fatal("expected rejection")
	}
	if bErr.kind != bearerErrIntrospectionUnavailable {
		t.Fatalf("a 429 (throttled) from the introspection endpoint must map to bearerErrIntrospectionUnavailable, got kind=%v reason=%q", bErr.kind, bErr.reason)
	}
}

func TestIntrospectionStatus_BearerPath_ActiveFalseStillRejectsToken(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": false})
	}))
	defer ts.Close()

	tObj := &TraefikOidc{
		logger:           newNoOpLogger(),
		introspectionURL: ts.URL,
		httpClient:       ts.Client(),
		clientID:         "test-client",
		clientSecret:     "test-secret",
	}
	bErr := tObj.introspectOnBearerPath("tok")
	if bErr == nil {
		t.Fatal("a 200 response with active=false must still reject the token")
	}
	if bErr.kind != bearerErrTokenInactive {
		t.Fatalf("a 200/active=false must map to bearerErrTokenInactive, got kind=%v reason=%q", bErr.kind, bErr.reason)
	}
}

// Bearer path: opaque tokens (buildPrincipalFromOpaqueIntrospection).

func TestIntrospectionStatus_BearerOpaque_401MapsToUnavailable(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusUnauthorized)
	defer ts.Close()

	tObj := &TraefikOidc{
		logger:            newNoOpLogger(),
		introspectionURL:  ts.URL,
		httpClient:        ts.Client(),
		clientID:          "test-client",
		clientSecret:      "test-secret",
		allowOpaqueTokens: true,
	}
	_, bErr := tObj.buildPrincipalFromOpaqueIntrospection("opaque-tok")
	if bErr == nil {
		t.Fatal("expected rejection")
	}
	if bErr.kind != bearerErrIntrospectionUnavailable {
		t.Fatalf("a 401 from the introspection endpoint must map to bearerErrIntrospectionUnavailable, got kind=%v reason=%q", bErr.kind, bErr.reason)
	}
}

// Session path (validateStandardTokensRS via validateOpaqueToken).

func TestIntrospectionStatus_SessionPath_401FallsThroughNoForcedRefresh(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusUnauthorized)
	defer ts.Close()

	const idToken = "dummy-but-cached-id-token"
	tc := NewTokenCache()
	tc.Set(idToken, map[string]interface{}{"exp": float64(time.Now().Add(time.Hour).Unix())}, time.Hour)

	verifier := NewUnifiedMockTokenVerifier()
	verifier.SetTokenValid(idToken, true)

	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionURL:          ts.URL,
		httpClient:                ts.Client(),
		allowOpaqueTokens:         true,
		requireTokenIntrospection: false,
		tokenCache:                tc,
		tokenVerifier:             verifier,
		clientID:                  "test-client",
		clientSecret:              "test-secret",
	}
	rs := &requestState{
		authenticated: true,
		accessToken:   "OpaqueNotARealJwt-1234567890",
		refreshToken:  "refresh-token-value",
		idToken:       idToken,
	}
	_, shouldRefresh, _ := tObj.validateStandardTokensRS(rs)
	if shouldRefresh {
		t.Error("a 401 from the introspection endpoint (our own credentials rejected) is not a verdict on the token; it must fall through to ID-token validation, not force a refresh")
	}
}

func TestIntrospectionStatus_SessionPath_429FallsThroughNoForcedRefresh(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusTooManyRequests)
	defer ts.Close()

	const idToken = "dummy-but-cached-id-token"
	tc := NewTokenCache()
	tc.Set(idToken, map[string]interface{}{"exp": float64(time.Now().Add(time.Hour).Unix())}, time.Hour)

	verifier := NewUnifiedMockTokenVerifier()
	verifier.SetTokenValid(idToken, true)

	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionURL:          ts.URL,
		httpClient:                ts.Client(),
		allowOpaqueTokens:         true,
		requireTokenIntrospection: false,
		tokenCache:                tc,
		tokenVerifier:             verifier,
		clientID:                  "test-client",
		clientSecret:              "test-secret",
	}
	rs := &requestState{
		authenticated: true,
		accessToken:   "OpaqueNotARealJwt-1234567890",
		refreshToken:  "refresh-token-value",
		idToken:       idToken,
	}
	_, shouldRefresh, _ := tObj.validateStandardTokensRS(rs)
	if shouldRefresh {
		t.Error("a 429 (throttled) from the introspection endpoint must be treated as transient, not force a refresh")
	}
}

// The session path must classify by HTTP status, not by error text: the *HTTPError message embeds
// up to 10 KiB of the IdP body, so a 401 body containing "revoked" must not force a refresh.
func TestIntrospectionStatus_SessionPath_401BodyTextNoLongerForcesRefresh(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"client secret has been revoked"}`))
	}))
	defer ts.Close()

	const idToken = "dummy-but-cached-id-token"
	tc := NewTokenCache()
	tc.Set(idToken, map[string]interface{}{"exp": float64(time.Now().Add(time.Hour).Unix())}, time.Hour)

	verifier := NewUnifiedMockTokenVerifier()
	verifier.SetTokenValid(idToken, true)

	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionURL:          ts.URL,
		httpClient:                ts.Client(),
		allowOpaqueTokens:         true,
		requireTokenIntrospection: false,
		tokenCache:                tc,
		tokenVerifier:             verifier,
		clientID:                  "test-client",
		clientSecret:              "test-secret",
	}
	rs := &requestState{
		authenticated: true,
		accessToken:   "OpaqueNotARealJwt-1234567890",
		refreshToken:  "refresh-token-value",
		idToken:       idToken,
	}
	_, shouldRefresh, _ := tObj.validateStandardTokensRS(rs)
	if shouldRefresh {
		t.Error("a 401 whose body contains 'revoked' is our own client credentials being rejected (RFC 7662 s2.3), not a verdict on the presented token; it must not force a refresh")
	}
}

func TestIntrospectionStatus_SessionPath_ActiveFalseStillForcesRefresh(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": false})
	}))
	defer ts.Close()

	const idToken = "dummy-but-cached-id-token"
	tc := NewTokenCache()
	tc.Set(idToken, map[string]interface{}{"exp": float64(time.Now().Add(time.Hour).Unix())}, time.Hour)

	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionURL:          ts.URL,
		httpClient:                ts.Client(),
		allowOpaqueTokens:         true,
		requireTokenIntrospection: false,
		tokenCache:                tc,
		clientID:                  "test-client",
		clientSecret:              "test-secret",
	}
	rs := &requestState{
		authenticated: true,
		accessToken:   "OpaqueNotARealJwt-1234567890",
		refreshToken:  "refresh-token-value",
		idToken:       idToken,
	}
	_, shouldRefresh, _ := tObj.validateStandardTokensRS(rs)
	if !shouldRefresh {
		t.Error("a 200 response with active=false is a definite revocation and must still force a refresh")
	}
}

// A 5xx does not force a refresh either.
func TestIntrospectionStatus_SessionPath_500FallsThroughNoForcedRefresh(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusInternalServerError)
	defer ts.Close()

	const idToken = "dummy-but-cached-id-token"
	tc := NewTokenCache()
	tc.Set(idToken, map[string]interface{}{"exp": float64(time.Now().Add(time.Hour).Unix())}, time.Hour)

	verifier := NewUnifiedMockTokenVerifier()
	verifier.SetTokenValid(idToken, true)

	tObj := &TraefikOidc{
		logger:                    newNoOpLogger(),
		introspectionURL:          ts.URL,
		httpClient:                ts.Client(),
		allowOpaqueTokens:         true,
		requireTokenIntrospection: false,
		tokenCache:                tc,
		tokenVerifier:             verifier,
		clientID:                  "test-client",
		clientSecret:              "test-secret",
	}
	rs := &requestState{
		authenticated: true,
		accessToken:   "OpaqueNotARealJwt-1234567890",
		refreshToken:  "refresh-token-value",
		idToken:       idToken,
	}
	_, shouldRefresh, _ := tObj.validateStandardTokensRS(rs)
	if shouldRefresh {
		t.Error("a 500 from the introspection endpoint is transient, not a verdict on the token; it must fall through to ID-token validation, not force a refresh")
	}
}

// validateOpaqueToken must return the *HTTPError unwrapped: validateStandardTokensRS uses a plain
// type assertion, because errors.As panics under yaegi for interpreted types and a wrapped one
// cannot be recovered by errors.Unwrap there.
func TestValidateOpaqueToken_HTTPErrorReturnedUnwrapped(t *testing.T) {
	ts := introspectionStatusServer(t, http.StatusTooManyRequests)
	defer ts.Close()

	tObj := &TraefikOidc{
		logger:            newNoOpLogger(),
		introspectionURL:  ts.URL,
		httpClient:        ts.Client(),
		clientID:          "test-client",
		clientSecret:      "test-secret",
		allowOpaqueTokens: true,
	}

	err := tObj.validateOpaqueToken("opaque-tok")
	if err == nil {
		t.Fatal("expected an error for a 429 introspection response")
	}
	httpErr, ok := err.(*HTTPError)
	if !ok {
		t.Fatalf("expected validateOpaqueToken to return *HTTPError unwrapped, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected StatusCode=429, got %d", httpErr.StatusCode)
	}
	if errors.Unwrap(err) != nil {
		t.Fatal("expected validateOpaqueToken's *HTTPError to carry no further Unwrap chain")
	}
}
