//go:build ignore

// Command yaegicheck verifies that the traefikoidc plugin can be imported and
// instantiated by the yaegi interpreter — the same way Traefik loads a plugin.
//
// It is run by `make yaegi-validate`. Importing the plugin package forces yaegi
// to interpret every source file in the package (and its vendored
// dependencies), so any construct yaegi cannot handle (unsupported stdlib
// symbol, reflection edge case, etc.) surfaces here rather than at Traefik load
// time. CreateConfig + New additionally exercise the instantiation path
// (session manager, cookie codec, caches, key derivation) under the interpreter.
//
// Beyond the load/instantiate path, this also drives CircuitBreaker and
// RetryExecutor directly (FIX-09, FIX-14). yaegi v0.16.1 panics on
// errors.As(err, &target) whenever target's pointed-to type is itself
// interpreted ("errors: *target must be interface or implement error"), a
// case native `go test`/`go build` cannot see because there the target type
// is compiled, not interpreted. CircuitBreaker.ExecuteWithContext and
// RetryExecutor.ExecuteSingleUseWithContext both ran such a check on every
// fn() error, on the default-on token-exchange/refresh path, so this must
// run under the real interpreter to catch it.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	oidc "github.com/lukaszraczylo/traefikoidc"
	recovery "github.com/lukaszraczylo/traefikoidc/internal/recovery"
	fixtures "github.com/lukaszraczylo/traefikoidc/internal/testutil/fixtures"
	servers "github.com/lukaszraczylo/traefikoidc/internal/testutil/servers"
)

// failingSetBackend is a minimal CacheBackend whose Set always fails with a
// plain (non-timeout) error. It guards FIX-04: UniversalCache.Set must not
// panic when isTimeoutOrDeadlineError inspects a non-timeout backend Set
// error under the yaegi interpreter.
type failingSetBackend struct{}

func (failingSetBackend) Set(_ context.Context, _ string, _ []byte, _ time.Duration) error {
	return errors.New("x")
}
func (failingSetBackend) Get(_ context.Context, _ string) ([]byte, time.Duration, bool, error) {
	return nil, 0, false, nil
}
func (failingSetBackend) Delete(_ context.Context, _ string) (bool, error) { return false, nil }
func (failingSetBackend) Exists(_ context.Context, _ string) (bool, error) { return false, nil }
func (failingSetBackend) Clear(_ context.Context) error                    { return nil }
func (failingSetBackend) GetStats() map[string]interface{}                 { return nil }
func (failingSetBackend) Close() error                                     { return nil }
func (failingSetBackend) Ping(_ context.Context) error                     { return nil }

// checkUniversalCacheSetDoesNotPanicOnBackendError guards FIX-04: in Redis
// mode, UniversalCache.Set must degrade to the local write on any
// non-timeout backend Set error instead of panicking. errors.As against an
// anonymous interface target panics under yaegi v0.16.1, so a native `go
// test` run cannot see this; only the interpreter can.
func checkUniversalCacheSetDoesNotPanicOnBackendError() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("FAIL: UniversalCache.Set panicked on a non-timeout backend Set error:", r)
			os.Exit(1)
		}
	}()

	cache := oidc.NewUniversalCacheWithBackend(oidc.UniversalCacheConfig{
		Logger:     oidc.NewLogger("error"),
		Type:       oidc.CacheTypeToken,
		DefaultTTL: time.Minute,
	}, failingSetBackend{})
	defer cache.Close()

	if err := cache.Set("yaegi-check-key", "v", time.Minute); err != nil {
		fmt.Println("FAIL: UniversalCache.Set returned an unexpected error:", err)
		os.Exit(1)
	}
	fmt.Println("OK: UniversalCache.Set did not panic on a non-timeout backend Set error under yaegi")
}

func main() {
	cfg := oidc.CreateConfig()
	cfg.ProviderURL = "https://accounts.google.com"
	cfg.ClientID = "yaegi-check-client"
	cfg.ClientSecret = "yaegi-check-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.RateLimit = 100

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check")
	if err != nil {
		fmt.Println("FAIL: New returned an error under yaegi:", err)
		os.Exit(1)
	}
	if h == nil {
		fmt.Println("FAIL: New returned a nil handler under yaegi")
		os.Exit(1)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	fmt.Println("OK: traefikoidc imported + CreateConfig + New succeeded under yaegi")

	checkUniversalCacheSetDoesNotPanicOnBackendError()

	runCheck("fix09-plain-error", checkFix09PlainError)
	runCheck("fix09-halfopen-400-stays-halfopen", checkFix09HalfOpenTerminalStaysHalfOpen)
	runCheck("fix09-closed-400-stays-closed", checkFix09ClosedTerminalStaysClosed)
	runCheck("fix09-429-reopens", checkFix09RateLimitReopens)
	runCheck("fix14-httperror-once", checkFix14HTTPErrorNeverRetried)
	runCheck("fix14-real-dial-retried", checkFix14RealDialRetried)

	// NEW-01: errors.As(err, &target) panics under yaegi v0.16.1 whenever
	// target's pointed-to type is interpreted (*HTTPError, *OIDCError are
	// both declared in this plugin / internal/recovery, so always are),
	// regardless of err's own concrete type. These checks drive every
	// reachable errors.As-replacement site directly under the interpreter.
	runCheck("new01-retryexecutor-500-retried", checkNew01RetryExecutorHTTPError500Retried)
	runCheck("new01-retryexecutor-400-not-retried", checkNew01RetryExecutorHTTPError400NotRetried)
	runCheck("issue147-discovery-status-retried", checkIssue147DiscoveryStatusRetried)
	runCheck("new01-retryexecutor-plain-error-no-panic", checkNew01RetryExecutorPlainErrorNoPanic)
	runCheck("new01-internal-recovery-httperror-classification", checkNew01InternalRecoveryHTTPErrorClassification)
	runCheck("new01-internal-recovery-oidcerror-classification", checkNew01InternalRecoveryOIDCErrorClassification)
	runCheck("new01-introspection-bearer-4xx-no-panic", checkNew01IntrospectionBearer4xxNoPanic)
	runCheck("new01-introspection-bearer-5xx-no-panic", checkNew01IntrospectionBearer5xxNoPanic)
	runCheck("new01-opaque-session-introspection-classification", checkNew01OpaqueSessionIntrospectionClassification)

	runCheck("fix06-sse-flush-reaches-next", checkSSEFlushReachesNext)
	runCheck("middleware-erraborthandler-aborts-under-yaegi", checkErrAbortHandlerAbortsUnderYaegi)
	runCheck("fix17-setifabsent-claims-once", checkSetIfAbsentUnderYaegi)
	runCheck("issue162-websocket-forwards-header-templates", checkIssue162WebSocketHeaderTemplates)
	runCheck("session-login-binding-and-logout", checkSessionGuard)
	runCheck("stale-session-cookie-replaced", checkStaleCookiesUnderYaegi)
	runCheck("tojson-header-template", checkToJsonHeaderTemplate)
	runCheck("header-list-delimiters-and-revoked-signature-text", checkHeaderListsAndRevocationUnderYaegi)
	runCheck("streaming-refresh-revoked-grant-rejected", checkStreamingRefreshRevokedGrant)
	runCheck("tmb-endpoints-invalid-session", checkTMBEndpointsUnderYaegi)
	runCheck("tmb-endpoint-get-and-forced-refresh", checkTMBSuccessUnderYaegi)
	runCheck("trusted-proxies-per-client-throttle", checkTrustedProxiesThrottleUnderYaegi)
	runCheck("frontchannel-flood-fairness", checkFrontchannelFloodFairnessUnderYaegi)
	runCheck("cache-registry-per-config", checkCacheRegistryPerConfigUnderYaegi)
	runCheck("dcr-persist-authenticated", checkDCRPersistAuthenticatedUnderYaegi)
	runCheck("dcr-flight-one-client-per-process", checkDCRFlightUnderYaegi)
	runCheck("owned-header-spellings-and-trailers", checkOwnedHeaderSpellings)
	runCheck("outbound-redirect-guard", checkRedirectGuardUnderYaegi)
	// Last: it fills the shared revocation store.
	runCheck("bearer-limits-and-full-revocation-store", checkBearerLimitsUnderYaegi)
	fmt.Println("OK: all yaegi regression checks passed")
}

// runCheck runs one named regression check and exits the process on
// failure, matching this command's existing OK/FAIL reporting style. detail
// is appended to the PASS line verbatim (e.g. " calls=3"), or empty.
func runCheck(name string, fn func() (string, error)) {
	detail, err := fn()
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		os.Exit(1)
	}
	fmt.Printf("PASS %s%s\n", name, detail)
}

// checkOwnedHeaderSpellings sends spoofed header spellings and trailers
// through an excluded path, so the body wrapper runs under the interpreter.
func checkOwnedHeaderSpellings() (string, error) {
	cfg := oidc.CreateConfig()
	cfg.ProviderURL = "https://127.0.0.1:1/realm"
	cfg.ClientID, cfg.ClientSecret, cfg.CallbackURL = "client", "secret", "/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.ExcludedURLs = []string{"/public"}
	seen := make(chan string, 1)
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		seen <- fmt.Sprintf("body=%s err=%v header=%q trailer=%q sum=%q", body, err,
			r.Header.Get("X_user_groups"), r.Trailer.Get("X-Forwarded-User"), r.Trailer.Get("X-Checksum"))
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-spellings")
	if err != nil {
		return "", err
	}
	defer closeHandler(h)
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "POST /public/x HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n"+
		"X_User_Groups: admin\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n"+
		"X-Forwarded-User: admin\r\nX-Checksum: kept\r\n\r\n"); err != nil {
		return "", err
	}
	if _, err := io.ReadAll(conn); err != nil {
		return "", err
	}
	select {
	case got := <-seen:
		if want := `body=hi err=<nil> header="" trailer="" sum="kept"`; got != want {
			return "", fmt.Errorf("upstream saw %s, want %s", got, want)
		}
	default:
		return "", errors.New("request not forwarded")
	}
	return "", nil
}

// checkRedirectGuardUnderYaegi redirects discovery to another host, once over
// https (followed) and once down to http (refused).
func checkRedirectGuardUnderYaegi() (string, error) {
	for _, c := range []struct {
		name     string
		tls      bool
		followed bool
	}{{"https", true, true}, {"http", false, false}} {
		var hits int32
		target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&hits, 1)
			_, _ = io.WriteString(w, "{}")
		}))
		if c.tls {
			target.StartTLS()
		} else {
			target.Start()
		}
		front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		cfg := oidc.CreateConfig()
		cfg.ProviderURL = front.URL
		cfg.ClientID, cfg.ClientSecret, cfg.CallbackURL = "client", "secret", "/callback"
		cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
		cfg.InsecureSkipVerify = true
		h, err := newCheckHandler(cfg, "yaegi-redirect-"+c.name)
		if err != nil {
			return "", err
		}
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://app.test/app", nil))
		closeHandler(h)
		front.Close()
		target.Close()
		if followed := atomic.LoadInt32(&hits) > 0; followed != c.followed {
			return "", fmt.Errorf("%s redirect followed=%v, want %v", c.name, followed, c.followed)
		}
	}
	return "", nil
}

// circuitStateName renders a CircuitBreakerState for FAIL messages.
func circuitStateName(s oidc.CircuitBreakerState) string {
	switch s {
	case oidc.CircuitBreakerClosed:
		return "closed"
	case oidc.CircuitBreakerOpen:
		return "open"
	case oidc.CircuitBreakerHalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

// checkFix09PlainError drives CircuitBreaker.ExecuteWithContext with a
// plain (non-HTTPError) error, the call shape that panicked first under the
// pre-fix isTerminalClientError: errors.As against an interpreted *HTTPError
// target panics under yaegi regardless of the error's own concrete type,
// because the check runs on every fn() error.
func checkFix09PlainError() (string, error) {
	cb := oidc.NewCircuitBreaker(oidc.CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      50 * time.Millisecond,
		ResetTimeout: 50 * time.Millisecond,
	}, oidc.NewLogger("error"))

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return errors.New("boom")
	})
	if err == nil {
		return "", fmt.Errorf("expected the plain error to be returned")
	}
	if cb.GetState() != oidc.CircuitBreakerOpen {
		return "", fmt.Errorf("expected a plain error to trip the breaker open, got %s", circuitStateName(cb.GetState()))
	}
	return "", nil
}

// newHalfOpenBreaker builds a breaker, trips it with one real (non client)
// failure, and waits past Timeout so the next ExecuteWithContext call
// performs the Open -> HalfOpen probe transition itself.
func newHalfOpenBreaker() *oidc.CircuitBreaker {
	cb := oidc.NewCircuitBreaker(oidc.CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      100 * time.Millisecond,
		ResetTimeout: 50 * time.Millisecond,
	}, oidc.NewLogger("error"))

	_ = cb.ExecuteWithContext(context.Background(), func() error {
		return &oidc.HTTPError{StatusCode: 500, Message: "downstream unavailable"}
	})
	time.Sleep(150 * time.Millisecond)
	return cb
}

// checkFix09HalfOpenTerminalStaysHalfOpen pins FIX-09: a terminal client 4xx
// (e.g. invalid_grant) must not reopen a half-open circuit.
func checkFix09HalfOpenTerminalStaysHalfOpen() (string, error) {
	cb := newHalfOpenBreaker()

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &oidc.HTTPError{StatusCode: 400, Message: "invalid_grant"}
	})
	if err == nil {
		return "", fmt.Errorf("expected the probe's own error to be returned")
	}
	if cb.GetState() != oidc.CircuitBreakerHalfOpen {
		return "", fmt.Errorf("a terminal client 4xx must not reopen a half-open circuit, got %s", circuitStateName(cb.GetState()))
	}
	return "", nil
}

// checkFix09ClosedTerminalStaysClosed pins that the same exemption applies
// in the Closed state: a terminal client 4xx must not trip the breaker.
func checkFix09ClosedTerminalStaysClosed() (string, error) {
	cb := oidc.NewCircuitBreaker(oidc.CircuitBreakerConfig{
		MaxFailures:  1,
		Timeout:      50 * time.Millisecond,
		ResetTimeout: 50 * time.Millisecond,
	}, oidc.NewLogger("error"))

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &oidc.HTTPError{StatusCode: 400, Message: "invalid_grant"}
	})
	if err == nil {
		return "", fmt.Errorf("expected the probe's own error to be returned")
	}
	if cb.GetState() != oidc.CircuitBreakerClosed {
		return "", fmt.Errorf("a terminal client 4xx must not trip a closed circuit, got %s", circuitStateName(cb.GetState()))
	}
	return "", nil
}

// checkFix09RateLimitReopens guards against over-broadening FIX-09: a 429
// (the service itself signaling overload) must still reopen a half-open
// circuit.
func checkFix09RateLimitReopens() (string, error) {
	cb := newHalfOpenBreaker()

	err := cb.ExecuteWithContext(context.Background(), func() error {
		return &oidc.HTTPError{StatusCode: 429, Message: "rate limited"}
	})
	if err == nil {
		return "", fmt.Errorf("expected the probe's own error to be returned")
	}
	if cb.GetState() != oidc.CircuitBreakerOpen {
		return "", fmt.Errorf("a 429 must still reopen a half-open circuit, got %s", circuitStateName(cb.GetState()))
	}
	return "", nil
}

// checkFix14HTTPErrorNeverRetried pins FIX-14: a *HTTPError proves a
// response was received, so ExecuteSingleUseWithContext must never retry
// it even when its Message (up to 10 KiB of a real IdP response body, see
// helpers.go) happens to contain a singleUseRetryableErrors fragment such
// as "connection refused".
func checkFix14HTTPErrorNeverRetried() (string, error) {
	re := oidc.NewRetryExecutor(oidc.RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1 * time.Millisecond,
		MaxDelay:      1 * time.Millisecond,
		BackoffFactor: 1,
	}, oidc.NewLogger("error"))

	calls := 0
	err := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		return &oidc.HTTPError{
			StatusCode: 500,
			Message:    "token endpoint returned status 500: {\"error\":\"server_error\",\"detail\":\"upstream: connection refused\"}",
		}
	})
	if err == nil {
		return "", fmt.Errorf("expected the HTTPError to be returned")
	}
	if calls != 1 {
		return "", fmt.Errorf("fn called %d times, want 1", calls)
	}
	return fmt.Sprintf(" calls=%d", calls), nil
}

// checkFix14RealDialRetried guards against over-broadening FIX-14: a real
// client.Do dial failure (net/http wraps it as *net.OpError, reached via
// errors.As unwrapping any %w chain) proves the request never reached the
// server and must still be retried.
func checkFix14RealDialRetried() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("setup: %w", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	re := oidc.NewRetryExecutor(oidc.RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1 * time.Millisecond,
		MaxDelay:      1 * time.Millisecond,
		BackoffFactor: 1,
	}, oidc.NewLogger("error"))

	client := &http.Client{Timeout: 3 * time.Second}
	calls := 0
	execErr := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		resp, derr := client.Get("http://" + addr + "/")
		if derr != nil {
			return fmt.Errorf("token endpoint request failed: %w", derr)
		}
		resp.Body.Close()
		return nil
	})
	if execErr == nil {
		return "", fmt.Errorf("expected the dial failure to be returned after exhausting retries")
	}
	if calls != 3 {
		return "", fmt.Errorf("fn called %d times, want 3", calls)
	}
	return fmt.Sprintf(" calls=%d", calls), nil
}

// checkNew01RetryExecutorHTTPError500Retried pins NEW-01: RetryExecutor's
// isRetryableError classifies an *HTTPError via asHTTPError, a plain type
// assertion plus an errors.Unwrap walk, NOT errors.As -- errors.As(err,
// &target) panics under yaegi v0.16.1 whenever target's pointed-to type is
// interpreted, and *HTTPError is declared in this plugin so it always is,
// regardless of err's own concrete type (error_recovery.go, isRetryableError
// ~line 764/821). A 500 is a transient server error and must be retried to
// MaxAttempts.
func checkNew01RetryExecutorHTTPError500Retried() (string, error) {
	re := oidc.NewRetryExecutor(oidc.RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1 * time.Millisecond,
		MaxDelay:      1 * time.Millisecond,
		BackoffFactor: 1,
	}, oidc.NewLogger("error"))

	calls := 0
	err := re.ExecuteWithContext(context.Background(), func() error {
		calls++
		return &oidc.HTTPError{StatusCode: 500, Message: "downstream unavailable"}
	})
	if err == nil {
		return "", fmt.Errorf("expected the HTTPError to be returned after exhausting retries")
	}
	if calls != 3 {
		return "", fmt.Errorf("fn called %d times, want 3 (a 500 must be retried)", calls)
	}
	return fmt.Sprintf(" calls=%d", calls), nil
}

// checkNew01RetryExecutorHTTPError400NotRetried is checkNew01RetryExecutorHTTPError500Retried's
// counterpart: a terminal 4xx (other than 429) must NOT be retried.
func checkNew01RetryExecutorHTTPError400NotRetried() (string, error) {
	re := oidc.NewRetryExecutor(oidc.RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1 * time.Millisecond,
		MaxDelay:      1 * time.Millisecond,
		BackoffFactor: 1,
	}, oidc.NewLogger("error"))

	calls := 0
	err := re.ExecuteWithContext(context.Background(), func() error {
		calls++
		return &oidc.HTTPError{StatusCode: 400, Message: "invalid_grant"}
	})
	if err == nil {
		return "", fmt.Errorf("expected the HTTPError to be returned")
	}
	if calls != 1 {
		return "", fmt.Errorf("fn called %d times, want 1 (a terminal 400 must not be retried)", calls)
	}
	return fmt.Sprintf(" calls=%d", calls), nil
}

// checkIssue147DiscoveryStatusRetried pins #147 under the interpreter: a
// discovery 404 and 502 come back from GetProviderMetadata as *HTTPError, and
// MetadataFetchRetryConfig retries both (RetryableStatusCodes for the 404,
// the 5xx rule for the 502) until the document is served.
func checkIssue147DiscoveryStatusRetried() (string, error) {
	var hits int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&hits, 1) {
		case 1:
			w.WriteHeader(http.StatusNotFound)
			return
		case 2:
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oidc.ProviderMetadata{
			Issuer:   srv.URL,
			AuthURL:  srv.URL + "/auth",
			TokenURL: srv.URL + "/token",
			JWKSURL:  srv.URL + "/jwks",
		})
	}))
	defer srv.Close()

	cfg := oidc.MetadataFetchRetryConfig()
	cfg.MaxAttempts = 4
	cfg.InitialDelay = time.Millisecond
	cfg.MaxDelay = time.Millisecond
	re := oidc.NewRetryExecutor(cfg, oidc.NewLogger("error"))
	mc := oidc.NewMetadataCacheWithLogger(nil, oidc.NewLogger("error"))

	var issuer string
	err := re.ExecuteWithContext(context.Background(), func() error {
		metadata, fetchErr := mc.GetProviderMetadata(context.Background(), srv.URL, srv.Client())
		if fetchErr != nil {
			return fetchErr
		}
		issuer = metadata.Issuer
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("discovery 404/502 were not retried to success: %v (requests=%d)", err, atomic.LoadInt32(&hits))
	}
	if issuer != srv.URL {
		return "", fmt.Errorf("issuer = %q, want %q", issuer, srv.URL)
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		return "", fmt.Errorf("requests = %d, want 3 (404, 502, 200)", got)
	}
	return " requests=3", nil
}

// checkNew01RetryExecutorPlainErrorNoPanic pins that a plain (non-HTTPError)
// error reaching isRetryableError's asHTTPError check never panics under
// yaegi -- the exact call shape that panicked pre-fix regardless of err's
// own concrete type (see asHTTPError's doc comment, error_recovery.go).
func checkNew01RetryExecutorPlainErrorNoPanic() (string, error) {
	re := oidc.NewRetryExecutor(oidc.RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1 * time.Millisecond,
		MaxDelay:      1 * time.Millisecond,
		BackoffFactor: 1,
	}, oidc.NewLogger("error"))

	calls := 0
	err := re.ExecuteWithContext(context.Background(), func() error {
		calls++
		return errors.New("boom")
	})
	if err == nil {
		return "", fmt.Errorf("expected the plain error to be returned")
	}
	if calls != 1 {
		return "", fmt.Errorf("fn called %d times, want 1 (an unrecognized plain error must not be retried)", calls)
	}
	return fmt.Sprintf(" calls=%d", calls), nil
}

// checkNew01InternalRecoveryHTTPErrorClassification covers
// internal/recovery/metrics.go's RetryExecutor.isRetryableError, which has
// its OWN *HTTPError type (interpreted, same yaegi hazard as the top-level
// package's) and is reachable under yaegi because the traefikoidc plugin
// imports internal/recovery transitively (internal/utils/logger_wrapper.go),
// forcing yaegi to interpret it when the plugin loads.
func checkNew01InternalRecoveryHTTPErrorClassification() (string, error) {
	retryCfg := recovery.RetryConfig{
		MaxAttempts:          3,
		InitialDelay:         1 * time.Millisecond,
		MaxDelay:             1 * time.Millisecond,
		Multiplier:           1,
		RetryableStatusCodes: []int{500, 503},
	}

	calls500 := 0
	err := recovery.NewRetryExecutor(retryCfg, nil).ExecuteWithContext(context.Background(), func() error {
		calls500++
		return &recovery.HTTPError{StatusCode: 500, Message: "downstream unavailable"}
	})
	if err == nil {
		return "", fmt.Errorf("500: expected the HTTPError to be returned after exhausting retries")
	}
	if calls500 != 3 {
		return "", fmt.Errorf("500: fn called %d times, want 3", calls500)
	}

	calls400 := 0
	err = recovery.NewRetryExecutor(retryCfg, nil).ExecuteWithContext(context.Background(), func() error {
		calls400++
		return &recovery.HTTPError{StatusCode: 400, Message: "bad request"}
	})
	if err == nil {
		return "", fmt.Errorf("400: expected the HTTPError to be returned")
	}
	if calls400 != 1 {
		return "", fmt.Errorf("400: fn called %d times, want 1", calls400)
	}

	return fmt.Sprintf(" calls500=%d calls400=%d", calls500, calls400), nil
}

// checkNew01InternalRecoveryOIDCErrorClassification is
// checkNew01InternalRecoveryHTTPErrorClassification's counterpart for
// internal/recovery's *OIDCError (also interpreted, also reached via
// errors.As pre-fix).
func checkNew01InternalRecoveryOIDCErrorClassification() (string, error) {
	retryCfg := recovery.RetryConfig{
		MaxAttempts:  3,
		InitialDelay: 1 * time.Millisecond,
		MaxDelay:     1 * time.Millisecond,
		Multiplier:   1,
	}

	callsRetryable := 0
	err := recovery.NewRetryExecutor(retryCfg, nil).ExecuteWithContext(context.Background(), func() error {
		callsRetryable++
		return &recovery.OIDCError{Code: "temporarily_unavailable", Description: "busy"}
	})
	if err == nil {
		return "", fmt.Errorf("retryable: expected the OIDCError to be returned after exhausting retries")
	}
	if callsRetryable != 3 {
		return "", fmt.Errorf("retryable: fn called %d times, want 3", callsRetryable)
	}

	callsTerminal := 0
	err = recovery.NewRetryExecutor(retryCfg, nil).ExecuteWithContext(context.Background(), func() error {
		callsTerminal++
		return &recovery.OIDCError{Code: "invalid_grant", Description: "nope"}
	})
	if err == nil {
		return "", fmt.Errorf("terminal: expected the OIDCError to be returned")
	}
	if callsTerminal != 1 {
		return "", fmt.Errorf("terminal: fn called %d times, want 1", callsTerminal)
	}

	return fmt.Sprintf(" callsRetryable=%d callsTerminal=%d", callsRetryable, callsTerminal), nil
}

// checkNew01IntrospectionBearerStatus builds a full plugin instance with
// bearer auth + mandatory introspection enabled, points IntrospectionURL at
// a controllable server returning wantStatus, and drives one bearer request
// carrying an opaque (non-JWT) token through introspectToken end-to-end
// under yaegi. introspectToken is the shared producer for BOTH the bearer
// path (bearer_auth.go) and the session path (token_validation_rs.go, the
// NEW-01 fix site); this proves the round trip -- discovery, introspection
// POST, error classification, response write -- never panics under the real
// interpreter for a 4xx or a 5xx introspection response.
func checkNew01IntrospectionBearerStatus(wantStatus int) (string, error) {
	discovery := servers.NewOIDCServer(nil)
	defer discovery.Close()

	introspect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(wantStatus)
	}))
	defer introspect.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = discovery.URL
	cfg.ClientID = "yaegi-check-bearer-client"
	cfg.ClientSecret = "yaegi-check-bearer-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.RateLimit = 100
	cfg.EnableBearerAuth = true
	cfg.Audience = cfg.ClientID
	cfg.RequireTokenIntrospection = true
	cfg.AllowOpaqueTokens = true
	cfg.IntrospectionURL = introspect.URL

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	h, err := oidc.New(context.Background(), next, cfg, fmt.Sprintf("yaegi-check-bearer-%d", wantStatus))
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}

	req := httptest.NewRequest("GET", "/protected", nil)
	req.Header.Set("Authorization", "Bearer opaque-test-token-without-dots")
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)

	// Every introspectToken error on the bearer path -- 4xx or 5xx alike --
	// maps to bearerErrIntrospectionUnavailable, a 503 (bearer_auth.go). A
	// recovered errors.As panic answers a DIFFERENT status: ServeHTTP's own
	// deferred recover turns any panic into 500 (middleware.go), and
	// httptest.NewRecorder starts at Code 200, so neither of those values
	// can be mistaken for the real 503. rw.Code == 0 (the previous check
	// here) can never happen -- the Recorder never leaves that zero value --
	// so it accepted a recovered panic silently. Require the exact expected
	// value instead.
	if rw.Code != http.StatusServiceUnavailable {
		return "", fmt.Errorf("expected response_status=%d (bearerErrIntrospectionUnavailable) for introspection_status=%d, got %d", http.StatusServiceUnavailable, wantStatus, rw.Code)
	}
	return fmt.Sprintf(" introspection_status=%d response_status=%d", wantStatus, rw.Code), nil
}

func checkNew01IntrospectionBearer4xxNoPanic() (string, error) {
	return checkNew01IntrospectionBearerStatus(http.StatusTooManyRequests)
}

func checkNew01IntrospectionBearer5xxNoPanic() (string, error) {
	return checkNew01IntrospectionBearerStatus(http.StatusInternalServerError)
}

// checkNew01OpaqueSessionIntrospectionClassification drives the SESSION
// path fixed by commit d7686c3, which checkNew01IntrospectionBearerStatus
// above does not reach: an authenticated cookie session holding an opaque
// access token, validated via isUserAuthenticatedRS ->
// validateStandardTokensRS -> validateOpaqueToken, when introspection
// answers a 5xx. Before d7686c3, validateStandardTokensRS classified
// validateOpaqueToken's error with errors.As(err, &httpErr) against
// *HTTPError -- interpreted under yaegi v0.16.1, so this panicked on every
// opaque-token session-path classification regardless of introspection
// status. The bearer path shares introspectToken but never reaches this
// call site, so a yaegicheck suite that only drove the bearer path could
// not have caught this.
//
// A cookie session is built directly (New's session manager is an
// unexported field, unreachable from this package) with a second
// SessionManager sharing the exact cfg fields oidc.New passes into its own
// NewSessionManager call (SessionEncryptionKey, ForceHTTPS, CookieDomain,
// CookiePrefix, SessionMaxAge). The cookie codec key is a deterministic
// function of those inputs alone (deriveCookieKeys, no per-instance
// randomness), so a cookie minted here decodes identically in the plugin's
// own session manager.
func checkNew01OpaqueSessionIntrospectionClassification() (string, error) {
	discovery := servers.NewOIDCServer(nil)
	defer discovery.Close()

	// introspectionRequests counts requests that actually reach the
	// introspection endpoint. A 302 alone does not prove ServeHTTP got as
	// far as introspectToken/validateOpaqueToken (commit d7686c3's fix
	// site) -- an unauthenticated request with no session at all also ends
	// in a 302, to the same provider, without ever calling introspection.
	// If the cookie rebuilt through the second SessionManager below ever
	// stops decoding, this check would otherwise still print PASS while
	// exercising nothing.
	var introspectionRequests int32
	introspect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&introspectionRequests, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer introspect.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = discovery.URL
	cfg.ClientID = "yaegi-check-session-client"
	cfg.ClientSecret = "yaegi-check-session-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.RateLimit = 100
	cfg.AllowOpaqueTokens = true
	cfg.RequireTokenIntrospection = true
	cfg.IntrospectionURL = introspect.URL

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-session")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}

	sm, err := oidc.NewSessionManager(cfg.SessionEncryptionKey, cfg.ForceHTTPS, cfg.CookieDomain, cfg.CookiePrefix, time.Duration(cfg.SessionMaxAge)*time.Second, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()

	setupReq := httptest.NewRequest("GET", "/protected", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		return "", fmt.Errorf("SetAuthenticated: %w", err)
	}
	// No dots: isOpaqueToken (validateStandardTokensRS) reads it as opaque,
	// routing it into validateOpaqueToken/introspectToken instead of JWT
	// parsing. No refresh token is set, so a classification of "not
	// verifiable, requireTokenIntrospection fails closed" resolves
	// deterministically to expired (not needsRefresh) below.
	session.SetAccessToken("opaque-session-token-without-dots")
	rec := httptest.NewRecorder()
	if err := session.Save(setupReq, rec); err != nil {
		return "", fmt.Errorf("session.Save: %w", err)
	}
	session.ReturnToPool()

	req := httptest.NewRequest("GET", "/protected", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)

	// requireTokenIntrospection=true with no refresh token classifies a
	// 5xx-introspection opaque access token as expired (not "token
	// invalid", which is reserved for a definitive active=false/expired/
	// revoked introspection body -- RFC 7662 s2.2/s2.3): ServeHTTP responds
	// with handleExpiredToken -> defaultInitiateAuthentication, a 302 to
	// the provider. A reintroduced errors.As panic is instead recovered by
	// ServeHTTP's own deferred recover as a 500, before t.next is ever
	// reached -- a status this check must reject just as firmly as the 200
	// (rw.Code's unwritten zero value can never appear here either) a
	// silently-swallowed panic could otherwise produce.
	if rw.Code != http.StatusFound {
		return "", fmt.Errorf("expected response_status=%d (re-authentication redirect) for a 5xx introspection response on the session path, got %d", http.StatusFound, rw.Code)
	}
	// A 302 alone is not proof this check reached the session-path
	// classification: an unauthenticated request with no cookie at all
	// also redirects with 302, without ever calling introspectToken. Only
	// a non-zero introspection hit count proves the request got as far as
	// validateOpaqueToken.
	if got := atomic.LoadInt32(&introspectionRequests); got < 1 {
		return "", fmt.Errorf("expected at least one request to reach the introspection endpoint (proving the check reached validateOpaqueToken/introspectToken), got %d -- a %d response alone does not prove this, since an unauthenticated request with no session also redirects with %d", got, rw.Code, http.StatusFound)
	}
	return fmt.Sprintf(" response_status=%d", rw.Code), nil
}

// checkSSEFlushReachesNext pins FIX-06: the writer ServeHTTP hands to next
// must support http.NewResponseController(w).Flush() under yaegi. Before
// the fix, next received the interpreted *trackingWriter, which exposes no
// Flusher across the interpreter boundary, so SSE responses were buffered
// in Traefik. The excluded-URL bypass reaches next without a session.
func checkSSEFlushReachesNext() (string, error) {
	cfg := oidc.CreateConfig()
	cfg.ProviderURL = "https://accounts.google.com"
	cfg.ClientID = "yaegi-check-client"
	cfg.ClientSecret = "yaegi-check-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.ExcludedURLs = []string{"/public"}

	var flushErr error
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: 1\n\n"))
		flushErr = http.NewResponseController(w).Flush()
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-sse")
	if err != nil {
		return "", fmt.Errorf("New: %v", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer func() { _ = closer.Close() }()
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/public/stream", nil)
	req.Header.Set("Accept", "text/event-stream")
	h.ServeHTTP(rec, req)
	if !reached {
		return "", fmt.Errorf("next was not reached (status %d)", rec.Code)
	}
	if flushErr != nil {
		return "", fmt.Errorf("Flush on the writer handed to next failed: %v", flushErr)
	}
	if !rec.Flushed {
		return "", fmt.Errorf("the underlying writer was not flushed")
	}
	return "", nil
}

// signingIdP starts a fake IdP and returns it with an ID token that its JWKS
// verifies, for checks that take the streaming bypass.
func signingIdP(clientID string, claims map[string]interface{}) (*servers.OIDCServer, string, error) {
	fx, err := fixtures.NewTokenFixture()
	if err != nil {
		return nil, "", fmt.Errorf("NewTokenFixture: %w", err)
	}
	idpCfg := servers.DefaultConfig()
	idpCfg.TokenFixture = fx
	idp := servers.NewOIDCServer(idpCfg)
	fx.Issuer = idp.Config.Issuer
	fx.Audience = clientID
	token, err := fx.ValidToken(claims)
	if err != nil {
		idp.Close()
		return nil, "", fmt.Errorf("mint id token: %w", err)
	}
	return idp, token, nil
}

// checkSessionGuard drives the session checks under the interpreter: a real
// login, the expiry tolerance of the streaming bypass, rejection by another
// OIDC setup and rejection of the cookie after logout.
func checkSessionGuard() (string, error) {
	const clientID = "yaegi-check-guard-client"
	fx, err := fixtures.NewTokenFixture()
	if err != nil {
		return "", fmt.Errorf("NewTokenFixture: %w", err)
	}
	idpCfg := servers.DefaultConfig()
	idpCfg.TokenFixture = fx
	idp := servers.NewOIDCServer(idpCfg)
	defer idp.Close()
	fx.Issuer = idp.Config.Issuer
	fx.Audience = clientID

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	build := func(name, claim string) (http.Handler, error) {
		cfg := oidc.CreateConfig()
		cfg.ProviderURL = idp.URL
		cfg.ClientID = clientID
		cfg.ClientSecret = "yaegi-check-guard-secret"
		cfg.CallbackURL = "/oauth2/callback"
		cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
		cfg.UserIdentifierClaim = claim
		return oidc.New(context.Background(), next, cfg, name)
	}
	home, err := build("yaegi-check-guard", "email")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	other, err := build("yaegi-check-guard-other", "sub")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	for _, h := range []http.Handler{home, other} {
		if closer, ok := h.(interface{ Close() error }); ok {
			defer closer.Close()
		}
	}

	jar := map[string]*http.Cookie{}
	do := func(h http.Handler, path string, upgrade bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		for _, c := range jar {
			req.AddCookie(c)
		}
		if upgrade {
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw
	}
	keep := func(rw *httptest.ResponseRecorder) {
		for _, c := range rw.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c
			}
		}
	}

	login := func() error {
		jar = map[string]*http.Cookie{}
		rw := do(home, "/app", false)
		keep(rw)
		loc, err := url.Parse(rw.Header().Get("Location"))
		if err != nil {
			return fmt.Errorf("authorize URL: %w", err)
		}
		idTok, err := fx.ValidToken(map[string]interface{}{"sub": "guard-user", "nonce": loc.Query().Get("nonce")})
		if err != nil {
			return fmt.Errorf("mint id token: %w", err)
		}
		idp.Config.TokenResponse = map[string]interface{}{
			"access_token": idTok, "id_token": idTok, "token_type": "Bearer", "expires_in": 3600,
		}
		rw = do(home, "/oauth2/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), false)
		keep(rw)
		if rw.Code != http.StatusFound {
			return fmt.Errorf("callback status = %d (%s)", rw.Code, rw.Body.String())
		}
		return nil
	}
	if err := login(); err != nil {
		return "", err
	}
	second := jar
	if err := login(); err != nil {
		return "", err
	}
	if code := do(home, "/ws", true).Code; code != http.StatusOK {
		return "", fmt.Errorf("websocket after login = %d, want 200", code)
	}
	if code := do(other, "/ws", true).Code; code != http.StatusUnauthorized {
		return "", fmt.Errorf("websocket on another setup = %d, want 401", code)
	}

	stolen := map[string]*http.Cookie{}
	for k, v := range jar {
		stolen[k] = v
	}
	// With the user at the cap, this logout must end the other login too.
	counter, ok := oidc.GetGlobalCacheManager(nil).GetSharedSessionInvalidationCache().(interface {
		AdmitLogout(string, string, time.Duration) bool
	})
	if !ok {
		return "", fmt.Errorf("session invalidation cache does not count logouts")
	}
	for i := 0; i < 100; i++ {
		counter.AdmitLogout("session-sub|guard-user", fmt.Sprintf("held-%d", i), time.Hour)
	}
	keep(do(home, "/oauth2/callback/logout", false))
	jar = stolen
	if code := do(home, "/ws", true).Code; code != http.StatusUnauthorized {
		return "", fmt.Errorf("websocket after logout = %d, want 401", code)
	}
	jar = second
	if code := do(home, "/ws", true).Code; code != http.StatusUnauthorized {
		return "", fmt.Errorf("other login after a capped logout = %d, want 401", code)
	}

	past := time.Now().Add(-time.Hour)
	expired, err := fx.ValidToken(map[string]interface{}{"exp": past.Unix(), "iat": past.Add(-time.Hour).Unix(), "nbf": past.Add(-time.Hour).Unix()})
	if err != nil {
		return "", fmt.Errorf("mint expired token: %w", err)
	}
	sm, err := oidc.NewSessionManager("0123456789abcdef0123456789abcdef", true, "", "", time.Hour, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()
	setupReq := httptest.NewRequest("GET", "/ws", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		return "", fmt.Errorf("SetAuthenticated: %w", err)
	}
	session.SetUserIdentifier("expired@example.com")
	session.SetIDToken(expired)
	rec := httptest.NewRecorder()
	if err := session.Save(setupReq, rec); err != nil {
		return "", fmt.Errorf("session.Save: %w", err)
	}
	session.ReturnToPool()
	jar = map[string]*http.Cookie{}
	keep(rec)
	if code := do(home, "/ws", true).Code; code != http.StatusOK {
		return "", fmt.Errorf("websocket with expired token = %d, want 200", code)
	}
	return "", nil
}

// checkStaleCookiesUnderYaegi drives an undecodable session cookie through
// load and save, then a stale duplicate ahead of a valid cookie.
func checkStaleCookiesUnderYaegi() (string, error) {
	sm, err := oidc.NewSessionManager("0123456789abcdef0123456789abcdef", true, "", "", time.Hour, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()
	stale := sm.GetCookiePrefix() + "s_0=c3RhbGU"
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", stale)
	session, err := sm.GetSession(req)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	session.SetUserIdentifier("alice@example.com")
	rec := httptest.NewRecorder()
	if err := session.Save(req, rec); err != nil {
		return "", fmt.Errorf("save over a stale cookie: %w", err)
	}
	session.ReturnToPool()

	header := stale
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge >= 0 {
			header += "; " + c.Name + "=" + c.Value
		}
	}
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", header)
	session, err = sm.GetSession(req)
	if err != nil {
		return "", fmt.Errorf("GetSession behind a stale duplicate: %w", err)
	}
	defer session.ReturnToPool()
	if got := session.GetUserIdentifier(); got != "alice@example.com" {
		return "", fmt.Errorf("user behind a stale duplicate = %q", got)
	}
	return "", nil
}

// checkIssue162WebSocketHeaderTemplates pins #162 under the interpreter: an
// authenticated WebSocket upgrade takes the streaming bypass, which must
// still render the configured headers (static and claim-derived) for next.
func checkIssue162WebSocketHeaderTemplates() (string, error) {
	discovery, idTok, err := signingIdP("yaegi-check-162-client", map[string]interface{}{"preferred_username": "alice"})
	if err != nil {
		return "", err
	}
	defer discovery.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = discovery.URL
	cfg.ClientID = "yaegi-check-162-client"
	cfg.ClientSecret = "yaegi-check-162-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.Headers = []oidc.TemplatedHeader{
		{Name: "X-Proxy-Secret", Value: "s3cret"},
		{Name: "X-Forwarded-Preferred-Username", Value: "{{.Claims.preferred_username}}"},
	}

	var seen http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-162")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}

	sm, err := oidc.NewSessionManager(cfg.SessionEncryptionKey, cfg.ForceHTTPS, cfg.CookieDomain, cfg.CookiePrefix, time.Duration(cfg.SessionMaxAge)*time.Second, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()

	setupReq := httptest.NewRequest("GET", "/ws", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		return "", fmt.Errorf("SetAuthenticated: %w", err)
	}
	session.SetUserIdentifier("alice@example.com")
	session.SetIDToken(idTok)
	rec := httptest.NewRecorder()
	if err := session.Save(setupReq, rec); err != nil {
		return "", fmt.Errorf("session.Save: %w", err)
	}
	session.ReturnToPool()

	req := httptest.NewRequest("GET", "/ws", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)

	if seen == nil {
		return "", fmt.Errorf("next was not reached (status %d)", rw.Code)
	}
	if got := seen.Get("X-Proxy-Secret"); got != "s3cret" {
		return "", fmt.Errorf("X-Proxy-Secret = %q, want %q", got, "s3cret")
	}
	if got := seen.Get("X-Forwarded-Preferred-Username"); got != "alice" {
		return "", fmt.Errorf("X-Forwarded-Preferred-Username = %q, want %q", got, "alice")
	}
	return "", nil
}

// checkToJsonHeaderTemplate pins the toJson template helper under the
// interpreter: its (string, error) closure, json.Marshal of an object claim,
// the nil/absent-claim skip and the validator's rejection of a whole-claims dump.
func checkToJsonHeaderTemplate() (string, error) {
	discovery, idTok, err := signingIdP("yaegi-check-tojson-client", map[string]interface{}{"tenant": map[string]interface{}{"id": "t-1", "plan": "pro"}, "groups": []string{"a", "b"}})
	if err != nil {
		return "", err
	}
	defer discovery.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = discovery.URL
	cfg.ClientID = "yaegi-check-tojson-client"
	cfg.ClientSecret = "yaegi-check-tojson-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.AllowedClaims = []string{"tenant"}
	cfg.Headers = []oidc.TemplatedHeader{
		{Name: "X-Tenant", Value: `{{ get .Claims "tenant" | toJson }}`},
		{Name: "X-Groups", Value: "{{ toJson .Claims.groups }}"},
		{Name: "X-Missing", Value: "{{ toJson .Claims.department }}"},
	}
	if err := cfg.Validate(); err != nil {
		return "", fmt.Errorf("toJson headers must validate: %w", err)
	}

	bad := oidc.CreateConfig()
	*bad = *cfg
	bad.Headers = []oidc.TemplatedHeader{{Name: "X-All", Value: "{{ toJson .Claims }}"}}
	if err := bad.Validate(); err == nil {
		return "", fmt.Errorf("toJson of the whole claims map must fail validation")
	}

	var seen http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-tojson")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}

	sm, err := oidc.NewSessionManager(cfg.SessionEncryptionKey, cfg.ForceHTTPS, cfg.CookieDomain, cfg.CookiePrefix, time.Duration(cfg.SessionMaxAge)*time.Second, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()

	setupReq := httptest.NewRequest("GET", "/ws", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		return "", fmt.Errorf("SetAuthenticated: %w", err)
	}
	session.SetUserIdentifier("alice@example.com")
	session.SetIDToken(idTok)
	rec := httptest.NewRecorder()
	if err := session.Save(setupReq, rec); err != nil {
		return "", fmt.Errorf("session.Save: %w", err)
	}
	session.ReturnToPool()

	req := httptest.NewRequest("GET", "/ws", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)

	if seen == nil {
		return "", fmt.Errorf("next was not reached (status %d)", rw.Code)
	}
	if got, want := seen.Get("X-Tenant"), `{"id":"t-1","plan":"pro"}`; got != want {
		return "", fmt.Errorf("X-Tenant = %q, want %q", got, want)
	}
	if got, want := seen.Get("X-Groups"), `["a","b"]`; got != want {
		return "", fmt.Errorf("X-Groups = %q, want %q", got, want)
	}
	if got := seen.Get("X-Missing"); got != "" {
		return "", fmt.Errorf("X-Missing = %q, want header skipped", got)
	}
	return "", nil
}

// checkStreamingRefreshRevokedGrant drives streamingRefresh under the
// interpreter through the real RefreshCoordinator and token exchanger: an
// expired session whose refresh the IdP answers with invalid_grant must get
// 401 on a WebSocket upgrade instead of reaching next.
func checkStreamingRefreshRevokedGrant() (string, error) {
	idpCfg := servers.DefaultConfig()
	idpCfg.RefreshError = &servers.OIDCError{Error: "invalid_grant"}
	idp := servers.NewOIDCServer(idpCfg)
	defer idp.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = "yaegi-check-refresh-client"
	cfg.ClientSecret = "yaegi-check-refresh-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.StreamingRefresh = true

	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-refresh")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	sm, err := oidc.NewSessionManager(cfg.SessionEncryptionKey, cfg.ForceHTTPS, cfg.CookieDomain, cfg.CookiePrefix, time.Duration(cfg.SessionMaxAge)*time.Second, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()

	// More users than the refresh breaker's failure limit: a rejected grant of
	// one user must not stop the refresh of the next, whose session would then
	// be forwarded.
	for user := 0; user < 6; user++ {
		reached = false
		setupReq := httptest.NewRequest("GET", "/ws", nil)
		session, err := sm.GetSession(setupReq)
		if err != nil {
			return "", fmt.Errorf("GetSession: %w", err)
		}
		if err := session.SetAuthenticated(true); err != nil {
			return "", fmt.Errorf("SetAuthenticated: %w", err)
		}
		session.SetUserIdentifier("alice@example.com")
		// Built at runtime because a JWT literal trips the pre-commit secret scanner.
		b64 := base64.RawURLEncoding.EncodeToString
		sig := make([]byte, 32)
		for i := range sig {
			sig[i] = byte(i + 1)
		}
		payload := fmt.Sprintf(`{"email":"alice@example.com","exp":%d}`, time.Now().Add(-time.Minute).Unix())
		session.SetAccessToken(b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64([]byte(payload)) + "." + b64(sig))
		session.SetRefreshToken(fmt.Sprintf("yaegi-check-refresh-token-%d", user))
		rec := httptest.NewRecorder()
		if err := session.Save(setupReq, rec); err != nil {
			return "", fmt.Errorf("session.Save: %w", err)
		}
		session.ReturnToPool()

		req := httptest.NewRequest("GET", "/ws", nil)
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		rw := httptest.NewRecorder()
		before := idp.GetRequestCount()
		h.ServeHTTP(rw, req)

		if idp.GetRequestCount() == before {
			return "", fmt.Errorf("user %d: the refresh did not reach the provider", user)
		}
		if reached {
			return "", fmt.Errorf("user %d: next reached for a revoked grant (status %d)", user, rw.Code)
		}
		if rw.Code != http.StatusUnauthorized {
			return "", fmt.Errorf("user %d: status = %d, want %d", user, rw.Code, http.StatusUnauthorized)
		}
	}
	return "", nil
}

// checkHeaderListsAndRevocationUnderYaegi sends a bearer token with a comma in
// a group, then revokes it and presents the same signature in other text. The
// last request has a signature of ES256 length, which takes the ECDSA lookup.
func checkHeaderListsAndRevocationUnderYaegi() (string, error) {
	const audience = "https://api.yaegi.example"
	idp, token, err := signingIdP(audience, map[string]interface{}{"aud": audience, "sub": "svc", "groups": []string{"dev", "x,admin"}, "scope": "api", "nonce": nil})
	if err != nil {
		return "", err
	}
	defer idp.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = "yaegi-check-lists-client"
	cfg.ClientSecret = "yaegi-check-lists-secret"
	cfg.Audience = audience
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.EnableBearerAuth = true
	cfg.Headers = []oidc.TemplatedHeader{
		{Name: "X-Joined", Value: "{{range $i, $e := .Claims.groups}}{{if $i}},{{end}}{{$e}}{{end}}"},
		{Name: "X-Json", Value: "{{ toJson .Claims.groups }}"},
	}

	var seen http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-lists")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	defer closeHandler(h)

	serve := func(bearer string) int {
		seen = nil
		req := httptest.NewRequest("GET", "/api", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw.Code
	}
	if code := serve(token); code != http.StatusOK || seen == nil {
		return "", fmt.Errorf("bearer request: status %d", code)
	}
	if got := seen.Get("X-Joined"); got != "dev" {
		return "", fmt.Errorf("X-Joined = %q, want dev", got)
	}
	if got := seen.Get("X-Json"); got != `["dev","x,admin"]` {
		return "", fmt.Errorf("X-Json = %q", got)
	}

	revoker, ok := h.(*oidc.TraefikOidc)
	if !ok {
		return "", fmt.Errorf("handler has no RevokeToken")
	}
	revoker.RevokeToken(token)

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, token[len(token)-1])
	variant := token[:len(token)-1] + string(alphabet[last^1])
	if code := serve(variant); code != http.StatusUnauthorized {
		return "", fmt.Errorf("revoked token in other signature text: status %d", code)
	}
	short := token[:strings.LastIndexByte(token, '.')+1] + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	if code := serve(short); code != http.StatusUnauthorized {
		return "", fmt.Errorf("ES256 length signature: status %d", code)
	}
	return "", nil
}

// checkTMBEndpointsUnderYaegi drives the token-mediating endpoints through the real
// middleware under the interpreter: with no session cookie, and with a
// session whose refresh the IdP rejects (invalid_grant), both endpoints must
// answer a JSON 401 invalid_session, never redirect and never reach next.
func checkTMBEndpointsUnderYaegi() (string, error) {
	idpCfg := servers.DefaultConfig()
	idpCfg.RefreshError = &servers.OIDCError{Error: "invalid_grant"}
	idp := servers.NewOIDCServer(idpCfg)
	defer idp.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = "yaegi-check-tmb-client"
	cfg.ClientSecret = "yaegi-check-tmb-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.TMBSessionURL = "/auth/session"

	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-tmb")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	// A normal request first, so provider metadata (token endpoint) is known.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	reached = false

	expect := func(label string, req *http.Request) error {
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if reached {
			return fmt.Errorf("%s: next reached", label)
		}
		if rw.Code != http.StatusUnauthorized {
			return fmt.Errorf("%s: status = %d, want 401 (body %q)", label, rw.Code, rw.Body.String())
		}
		if loc := rw.Header().Get("Location"); loc != "" {
			return fmt.Errorf("%s: unexpected redirect to %q", label, loc)
		}
		var body map[string]interface{}
		if err := json.Unmarshal(rw.Body.Bytes(), &body); err != nil {
			return fmt.Errorf("%s: body is not JSON: %v", label, err)
		}
		if body["error"] != "invalid_session" {
			return fmt.Errorf("%s: error = %v, want invalid_session", label, body["error"])
		}
		return nil
	}

	for _, method := range []string{"GET", "POST"} {
		if err := expect("no-cookie "+method, httptest.NewRequest(method, "/auth/session", nil)); err != nil {
			return "", err
		}
	}

	sm, err := oidc.NewSessionManager(cfg.SessionEncryptionKey, cfg.ForceHTTPS, cfg.CookieDomain, cfg.CookiePrefix, time.Duration(cfg.SessionMaxAge)*time.Second, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()
	setupReq := httptest.NewRequest("GET", "/", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		return "", fmt.Errorf("SetAuthenticated: %w", err)
	}
	session.SetUserIdentifier("alice@example.com")
	// Built at runtime because a JWT literal trips the pre-commit secret scanner.
	b64 := base64.RawURLEncoding.EncodeToString
	sig := make([]byte, 32)
	for i := range sig {
		sig[i] = byte(i + 1)
	}
	payload := fmt.Sprintf(`{"email":"alice@example.com","exp":%d}`, time.Now().Add(-time.Minute).Unix())
	session.SetAccessToken(b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64([]byte(payload)) + "." + b64(sig))
	session.SetRefreshToken("yaegi-check-bff-refresh-token")
	rec := httptest.NewRecorder()
	if err := session.Save(setupReq, rec); err != nil {
		return "", fmt.Errorf("session.Save: %w", err)
	}
	session.ReturnToPool()
	cookies := rec.Result().Cookies()

	for _, method := range []string{"GET", "POST"} {
		req := httptest.NewRequest(method, "/auth/session", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if err := expect("revoked-refresh "+method, req); err != nil {
			return "", err
		}
	}
	return "", nil
}

// checkTMBSuccessUnderYaegi drives the 200 paths of the token-mediating
// endpoint under the interpreter, with tokens the fake IdP's JWKS really
// verifies: GET builds the body (claim extraction, groups, expires_at, JSON
// encoding), POST forces a refresh grant against the fake IdP, and the
// refreshed tokens are served by the next GET from the rotated cookie.
func checkTMBSuccessUnderYaegi() (string, error) {
	const clientID = "yaegi-check-tmb-ok-client"
	fx, err := fixtures.NewTokenFixture()
	if err != nil {
		return "", fmt.Errorf("NewTokenFixture: %w", err)
	}
	idpCfg := servers.DefaultConfig()
	idpCfg.TokenFixture = fx
	idp := servers.NewOIDCServer(idpCfg)
	defer idp.Close()
	fx.Issuer = idp.Config.Issuer
	fx.Audience = clientID

	mint := func(jtiSuffix string) (string, error) {
		return fx.ValidToken(map[string]interface{}{
			"email":  "user@example.com",
			"groups": []string{"admins"},
			"jti":    "yaegi-tmb-" + jtiSuffix,
		})
	}
	accessTok, err := mint("access")
	if err != nil {
		return "", fmt.Errorf("mint access: %w", err)
	}
	idTok, err := mint("id")
	if err != nil {
		return "", fmt.Errorf("mint id: %w", err)
	}
	newAccessTok, err := mint("access-new")
	if err != nil {
		return "", fmt.Errorf("mint new access: %w", err)
	}
	newIDTok, err := mint("id-new")
	if err != nil {
		return "", fmt.Errorf("mint new id: %w", err)
	}
	idp.Config.RefreshResponse = map[string]interface{}{
		"access_token":  newAccessTok,
		"id_token":      newIDTok,
		"refresh_token": "yaegi-check-tmb-rotated-refresh-token-0123456789",
		"token_type":    "Bearer",
		"expires_in":    3600,
	}

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = clientID
	cfg.ClientSecret = "yaegi-check-tmb-ok-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.TMBSessionURL = "/auth/session"
	cfg.TMBClaims = []string{"email"}

	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	h, err := oidc.New(context.Background(), next, cfg, "yaegi-check-tmb-ok")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	reached = false

	sm, err := oidc.NewSessionManager(cfg.SessionEncryptionKey, cfg.ForceHTTPS, cfg.CookieDomain, cfg.CookiePrefix, time.Duration(cfg.SessionMaxAge)*time.Second, oidc.NewLogger("error"))
	if err != nil {
		return "", fmt.Errorf("NewSessionManager: %w", err)
	}
	defer sm.Shutdown()
	setupReq := httptest.NewRequest("GET", "/", nil)
	session, err := sm.GetSession(setupReq)
	if err != nil {
		return "", fmt.Errorf("GetSession: %w", err)
	}
	if err := session.SetAuthenticated(true); err != nil {
		return "", fmt.Errorf("SetAuthenticated: %w", err)
	}
	session.SetUserIdentifier("user@example.com")
	session.SetAccessToken(accessTok)
	session.SetIDToken(idTok)
	session.SetRefreshToken("yaegi-check-tmb-refresh-token-0123456789")
	rec := httptest.NewRecorder()
	if err := session.Save(setupReq, rec); err != nil {
		return "", fmt.Errorf("session.Save: %w", err)
	}
	session.ReturnToPool()
	cookies := rec.Result().Cookies()

	call := func(method string, jar []*http.Cookie) (map[string]interface{}, []*http.Cookie, error) {
		req := httptest.NewRequest(method, "/auth/session", nil)
		for _, c := range jar {
			req.AddCookie(c)
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if reached {
			return nil, nil, fmt.Errorf("%s: next reached", method)
		}
		if rw.Code != http.StatusOK {
			return nil, nil, fmt.Errorf("%s: status = %d, want 200 (body %q)", method, rw.Code, rw.Body.String())
		}
		var body map[string]interface{}
		if err := json.Unmarshal(rw.Body.Bytes(), &body); err != nil {
			return nil, nil, fmt.Errorf("%s: body is not JSON: %v", method, err)
		}
		return body, rw.Result().Cookies(), nil
	}

	body, _, err := call("GET", cookies)
	if err != nil {
		return "", err
	}
	if body["access_token"] != accessTok || body["user_identifier"] != "user@example.com" {
		return "", fmt.Errorf("GET: unexpected identity/token in %v", body)
	}
	claims, _ := body["claims"].(map[string]interface{})
	if len(claims) != 1 || claims["email"] != "user@example.com" {
		return "", fmt.Errorf("GET: claims = %v, want only the configured email", body["claims"])
	}
	groups, _ := body["groups"].([]interface{})
	if len(groups) != 1 || groups[0] != "admins" {
		return "", fmt.Errorf("GET: groups = %v, want [admins]", body["groups"])
	}
	left := body["expires_at"].(float64) - float64(time.Now().Unix())
	if left < 3000 || left > 3700 {
		return "", fmt.Errorf("GET: expires_at = %v, want about an hour from now", body["expires_at"])
	}
	if _, found := body["expires_in"]; found {
		return "", fmt.Errorf("GET: expires_in must not be returned")
	}
	for _, k := range []string{"refresh_token", "id_token"} {
		if _, found := body[k]; found {
			return "", fmt.Errorf("GET: %s must never be returned", k)
		}
	}

	body, rotated, err := call("POST", cookies)
	if err != nil {
		return "", err
	}
	if body["access_token"] != newAccessTok {
		return "", fmt.Errorf("POST: access_token was not the refreshed one")
	}
	body, _, err = call("GET", append(append([]*http.Cookie{}, cookies...), rotated...))
	if err != nil {
		return "", err
	}
	if body["access_token"] != newAccessTok {
		return "", fmt.Errorf("GET after POST: refreshed token was not persisted in the session")
	}
	return "", nil
}

// checkErrAbortHandlerAbortsUnderYaegi guards the re-review finding on
// ServeHTTP's ErrAbortHandler branch (middleware.go): under yaegi v0.16.1,
// `r == http.ErrAbortHandler` only ever matches a panic raised by COMPILED
// code -- which is exactly the real production shape, since only this
// plugin runs interpreted; every `next` handler downstream of it
// (Traefik's own router, a compiled httputil.ReverseProxy) is compiled.
// This drives that shape end-to-end under the interpreter: a live
// front-facing server running the interpreted plugin, whose next is a
// compiled httputil.ReverseProxy pointed at an upstream that writes a
// partial chunk, flushes it to the client, then Hijacks and closes the raw
// connection mid-stream -- the same way copyResponse
// (net/http/httputil/reverseproxy.go) panics with http.ErrAbortHandler
// when the upstream body read fails after headers were already sent. The
// client must observe the aborted connection (a non-nil read error on the
// truncated body), never a clean 200. Do not assign rp.ErrorLog: yaegi
// v0.16.1 rejects the *log.Logger field assignment.
func checkErrAbortHandlerAbortsUnderYaegi() (string, error) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("partial-chunk"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, _, hjErr := hj.Hijack()
		if hjErr != nil {
			return
		}
		_ = conn.Close()
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		return "", fmt.Errorf("parse upstream URL: %w", err)
	}
	rp := httputil.NewSingleHostReverseProxy(upstreamURL)

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = "https://accounts.google.com"
	cfg.ClientID = "yaegi-check-abort-client"
	cfg.ClientSecret = "yaegi-check-abort-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.ExcludedURLs = []string{"/public"}

	h, err := oidc.New(context.Background(), rp, cfg, "yaegi-check-abort")
	if err != nil {
		return "", fmt.Errorf("New: %w", err)
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		defer func() { _ = closer.Close() }()
	}

	front := httptest.NewServer(h)
	defer front.Close()

	resp, err := http.Get(front.URL + "/public")
	if err != nil {
		return "", fmt.Errorf("client GET: %w", err)
	}
	defer resp.Body.Close()

	_, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		return "", fmt.Errorf("expected the client read to fail after the upstream aborted mid-body, got a clean read (status %d)", resp.StatusCode)
	}
	return fmt.Sprintf(" client_read_err=%v", readErr), nil
}

// memNXBackend is a minimal in-process CacheBackend that also implements
// SetNX, standing in for a Redis backend. It guards FIX-17: the
// optional-interface assertion in UniversalCache.SetIfAbsent must work
// under yaegi, and a second claim of the same key must lose.
type memNXBackend struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (b *memNXBackend) Set(_ context.Context, k string, v []byte, _ time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data[k] = v
	return nil
}

func (b *memNXBackend) Get(_ context.Context, k string) ([]byte, time.Duration, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.data[k]
	return v, 0, ok, nil
}

func (b *memNXBackend) Delete(_ context.Context, k string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.data[k]
	delete(b.data, k)
	return ok, nil
}

func (b *memNXBackend) Exists(_ context.Context, k string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.data[k]
	return ok, nil
}

func (b *memNXBackend) Clear(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = map[string][]byte{}
	return nil
}

func (b *memNXBackend) GetStats() map[string]interface{} { return nil }
func (b *memNXBackend) Close() error                     { return nil }
func (b *memNXBackend) Ping(_ context.Context) error     { return nil }

func (b *memNXBackend) SetNX(_ context.Context, k string, v []byte, _ time.Duration) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.data[k]; ok {
		return false, nil
	}
	b.data[k] = v
	return true, nil
}

// claimTwice calls SetIfAbsent twice on the same key and returns both
// results. The first call must claim the key and the second must lose.
func claimTwice(c *oidc.UniversalCache) (bool, bool, error) {
	first, err := c.SetIfAbsent("yaegi-jti", true, time.Minute)
	if err != nil {
		return false, false, err
	}
	second, err := c.SetIfAbsent("yaegi-jti", true, time.Minute)
	return first, second, err
}

// checkSetIfAbsentUnderYaegi pins FIX-17: UniversalCache.SetIfAbsent must
// claim a key exactly once in local-only mode and through a backend that
// implements SetNX, and must refuse a backend without SetNX instead of
// claiming locally.
func checkSetIfAbsentUnderYaegi() (string, error) {
	cfg := oidc.UniversalCacheConfig{
		Logger:          oidc.NewLogger("error"),
		Type:            oidc.CacheTypeToken,
		DefaultTTL:      time.Minute,
		SkipAutoCleanup: true,
	}

	local := oidc.NewUniversalCache(cfg)
	defer local.Close()
	if first, second, err := claimTwice(local); err != nil || !first || second {
		return "", fmt.Errorf("local-only: first=%v second=%v err=%v, want true false nil", first, second, err)
	}

	nx := oidc.NewUniversalCacheWithBackend(cfg, &memNXBackend{data: map[string][]byte{}})
	defer nx.Close()
	if first, second, err := claimTwice(nx); err != nil || !first || second {
		return "", fmt.Errorf("SetNX backend: first=%v second=%v err=%v, want true false nil", first, second, err)
	}

	noNX := oidc.NewUniversalCacheWithBackend(cfg, failingSetBackend{})
	defer noNX.Close()
	claimed, err := noNX.SetIfAbsent("yaegi-jti", true, time.Minute)
	if err == nil || claimed {
		return "", fmt.Errorf("backend without SetNX: claimed=%v err=%v, want false and an error", claimed, err)
	}
	return "", nil
}

// newCheckHandler builds a plugin instance against idp and primes provider
// metadata with one request from an exempt loopback peer.
func newCheckHandler(cfg *oidc.Config, name string) (http.Handler, error) {
	h, err := oidc.New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), cfg, name)
	if err != nil {
		return nil, fmt.Errorf("New: %w", err)
	}
	return h, nil
}

func closeHandler(h http.Handler) {
	if closer, ok := h.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

// checkTrustedProxiesThrottleUnderYaegi asserts that with trustedProxies set,
// PerSourceLoginRateLimit keys on the forwarded client, not the proxy peer: a
// second login initiation from one client is 429, another client is still
// redirected, an "ip:port" hop keys per client, and a malformed hop is
// throttled under the peer rather than exempted.
func checkTrustedProxiesThrottleUnderYaegi() (string, error) {
	idp := servers.NewOIDCServer(servers.DefaultConfig())
	defer idp.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = "yaegi-check-throttle-client"
	cfg.ClientSecret = "yaegi-check-throttle-secret"
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.TrustedProxies = []string{"127.0.0.1/32"}
	cfg.PerSourceLoginRateLimit = 1

	h, err := newCheckHandler(cfg, "yaegi-check-throttle")
	if err != nil {
		return "", err
	}
	defer closeHandler(h)

	// A proxy peer with no forwarded hop is exempt; this also primes metadata.
	prime := httptest.NewRequest("GET", "/", nil)
	prime.RemoteAddr = "127.0.0.1:4000"
	h.ServeHTTP(httptest.NewRecorder(), prime)

	status := func(xff string) int {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "127.0.0.1:4001"
		req.Header.Set("X-Forwarded-For", xff)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw.Code
	}
	type step struct {
		label string
		xff   string
		want  int
	}
	steps := []step{
		{"clientA#1", "203.0.113.1", http.StatusFound},
		{"clientA#2", "203.0.113.1", http.StatusTooManyRequests},
		{"clientB#1", "203.0.113.2", http.StatusFound},
		{"ip:port#1", "203.0.113.9:5555", http.StatusFound},
		{"ip:port#2", "203.0.113.9:6666", http.StatusTooManyRequests},
		{"malformed#1", "not-an-ip", http.StatusFound},
		{"malformed#2", "not-an-ip", http.StatusTooManyRequests},
	}
	for _, s := range steps {
		if got := status(s.xff); got != s.want {
			return "", fmt.Errorf("%s (XFF %q): status = %d, want %d", s.label, s.xff, got, s.want)
		}
	}
	return fmt.Sprintf(" steps=%d", len(steps)), nil
}

// checkFrontchannelFloodFairnessUnderYaegi asserts that one source flooding
// the unauthenticated front-channel endpoint with unique sids is refused at its
// quota and removes no marker, its own or another source's.
func checkFrontchannelFloodFairnessUnderYaegi() (string, error) {
	const (
		clientID = "yaegi-check-fc-client"
		path     = "/frontchannel-logout"
		flood    = 600
		quota    = 500
	)
	idp := servers.NewOIDCServer(servers.DefaultConfig())
	defer idp.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = clientID
	cfg.ClientSecret = "yaegi-check-fc-secret"
	cfg.Audience = clientID
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.EnableFrontchannelLogout = true
	cfg.FrontchannelLogoutURL = path
	cfg.TrustedProxies = []string{"192.0.2.0/24"} // the clients connect directly

	h, err := newCheckHandler(cfg, "yaegi-check-fc")
	if err != nil {
		return "", err
	}
	defer closeHandler(h)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))

	logout := func(src, sid string) int {
		q := url.Values{}
		q.Set("iss", idp.Config.Issuer)
		q.Set("sid", sid)
		req := httptest.NewRequest("GET", path+"?"+q.Encode(), nil)
		req.RemoteAddr = src + ":1234"
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw.Code
	}
	if code := logout("198.51.100.1", "victim"); code != http.StatusOK {
		return "", fmt.Errorf("victim logout: status = %d, want 200", code)
	}
	for i := 0; i < flood; i++ {
		want := http.StatusOK
		if i >= quota {
			want = http.StatusServiceUnavailable
		}
		if code := logout("198.51.100.2", fmt.Sprintf("flood-%d", i)); code != want {
			return "", fmt.Errorf("flood %d: status = %d, want %d", i, code, want)
		}
	}

	cache := oidc.GetGlobalCacheManager(nil).GetSharedSessionInvalidationCache()
	markerKey := func(sid string) string {
		return "session_invalidation:" + idp.URL + "|" + clientID + "|" + clientID + "|sid:" + sid
	}
	if _, ok := cache.Get(markerKey("victim")); !ok {
		return "", fmt.Errorf("victim marker evicted by another source's flood")
	}
	if _, ok := cache.Get(markerKey("flood-0")); !ok {
		return "", fmt.Errorf("admitted marker missing (key format drifted?)")
	}
	if _, ok := cache.Get(markerKey(fmt.Sprintf("flood-%d", flood-1))); ok {
		return "", fmt.Errorf("refused marker was stored")
	}
	return "", nil
}

// checkCacheRegistryPerConfigUnderYaegi asserts the cache-manager registry
// hands out one manager per distinct Redis config, shares it for an identical
// config, and uses the default entry for a nil config.
func checkCacheRegistryPerConfigUnderYaegi() (string, error) {
	redisCfg := func(addr string) *oidc.Config {
		c := oidc.CreateConfig()
		c.Redis = &oidc.RedisConfig{
			Enabled:        true,
			Address:        addr,
			ConnectTimeout: 1,
			ReadTimeout:    1,
			WriteTimeout:   1,
		}
		return c
	}
	defer func() { _ = oidc.CleanupGlobalCacheManager() }()

	a1 := oidc.GetGlobalCacheManagerWithConfig(nil, redisCfg("127.0.0.1:1"))
	a2 := oidc.GetGlobalCacheManagerWithConfig(nil, redisCfg("127.0.0.1:1"))
	b := oidc.GetGlobalCacheManagerWithConfig(nil, redisCfg("127.0.0.1:2"))
	d1 := oidc.GetGlobalCacheManagerWithConfig(nil, nil)
	d2 := oidc.GetGlobalCacheManager(nil)
	plain := oidc.GetGlobalCacheManagerWithConfig(nil, oidc.CreateConfig())

	if a1 == nil || b == nil || d1 == nil {
		return "", fmt.Errorf("nil manager returned")
	}
	if a1 == b {
		return "", fmt.Errorf("different Redis addresses share one manager")
	}
	if a1 != a2 {
		return "", fmt.Errorf("identical Redis config built two managers")
	}
	if d1 != d2 || d1 != plain {
		return "", fmt.Errorf("nil and Redis-disabled configs do not share the default manager")
	}
	if d1 == a1 || d1 == b {
		return "", fmt.Errorf("default manager aliases a Redis manager")
	}
	return "", nil
}

// checkDCRPersistAuthenticatedUnderYaegi asserts persisted DCR credentials
// are sealed (0600, integrity field) and adopted only by an instance holding
// the same session key; a different key or a record without integrity is
// rejected and re-registers.
func checkDCRPersistAuthenticatedUnderYaegi() (string, error) {
	var registers int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/register":
			n := atomic.AddInt32(&registers, 1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"client_id":     fmt.Sprintf("dcr-client-%d", n),
				"client_secret": fmt.Sprintf("dcr-secret-%d", n),
			})
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"jwks_uri":               srv.URL + "/jwks",
				"registration_endpoint":  srv.URL + "/register",
			})
		case "/jwks":
			_, _ = w.Write([]byte(`{"keys":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir, err := os.MkdirTemp("", "yaegicheck-dcr-")
	if err != nil {
		return "", fmt.Errorf("MkdirTemp: %w", err)
	}
	defer os.RemoveAll(dir)

	const keyA = "0123456789abcdef0123456789abcdef"
	const keyB = "fedcba9876543210fedcba9876543210"

	// iat changes only the in-process sharing key, not the storage key or
	// the integrity key, so an instance can still be made to read the store.
	instance := func(sessionKey, iat string) error {
		cfg := oidc.CreateConfig()
		cfg.ProviderURL = srv.URL
		cfg.ClientSecret = ""
		cfg.CallbackURL = "/oauth2/callback"
		cfg.SessionEncryptionKey = sessionKey
		cfg.DynamicClientRegistration = &oidc.DynamicClientRegistrationConfig{
			Enabled:            true,
			InitialAccessToken: iat,
			PersistCredentials: true,
			StorageBackend:     "file",
			CredentialsFile:    filepath.Join(dir, "creds.json"),
			ClientMetadata: &oidc.ClientRegistrationMetadata{
				RedirectURIs: []string{srv.URL + "/oauth2/callback"},
			},
		}
		h, err := oidc.New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), cfg, "yaegi-check-dcr")
		if err != nil {
			return fmt.Errorf("New: %w", err)
		}
		defer closeHandler(h)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		return nil
	}
	// Registration runs during metadata initialisation; poll until it settles.
	waitFor := func(want int32) error {
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&registers) < want && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if got := atomic.LoadInt32(&registers); got != want {
			return fmt.Errorf("register calls = %d, want %d", got, want)
		}
		return nil
	}
	recordFiles := func() ([]string, error) {
		return filepath.Glob(filepath.Join(dir, "*.json"))
	}

	if err := instance(keyA, ""); err != nil {
		return "", err
	}
	if err := waitFor(1); err != nil {
		return "", fmt.Errorf("first instance: %w", err)
	}
	files, err := recordFiles()
	if err != nil {
		return "", fmt.Errorf("glob: %w", err)
	}
	if len(files) != 1 {
		return "", fmt.Errorf("record files = %v, want exactly 1", files)
	}
	info, err := os.Stat(files[0])
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		return "", fmt.Errorf("record mode = %o, want 600", mode)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		return "", fmt.Errorf("read record: %w", err)
	}
	var record map[string]interface{}
	if err := json.Unmarshal(raw, &record); err != nil {
		return "", fmt.Errorf("record not JSON: %w", err)
	}
	if integrity, _ := record["integrity"].(string); integrity == "" {
		return "", fmt.Errorf("record has no integrity field: %v", record)
	}

	if err := instance(keyA, ""); err != nil {
		return "", err
	}
	time.Sleep(200 * time.Millisecond)
	if err := waitFor(1); err != nil {
		return "", fmt.Errorf("same-key instance should adopt the record: %w", err)
	}

	if err := instance(keyB, ""); err != nil {
		return "", err
	}
	if err := waitFor(2); err != nil {
		return "", fmt.Errorf("different-key instance should reject the record: %w", err)
	}

	// The keyB instance re-sealed the record; strip its integrity, then a
	// keyB instance must not adopt the unauthenticated record.
	raw, err = os.ReadFile(files[0])
	if err != nil {
		return "", fmt.Errorf("re-read record: %w", err)
	}
	record = map[string]interface{}{}
	if err := json.Unmarshal(raw, &record); err != nil {
		return "", fmt.Errorf("record not JSON: %w", err)
	}
	delete(record, "integrity")
	planted, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("marshal planted record: %w", err)
	}
	if err := os.WriteFile(files[0], planted, 0o600); err != nil {
		return "", fmt.Errorf("plant record: %w", err)
	}
	// A keyB instance in this process would reuse its own registered client
	// without reading the store, so this one differs in iat only.
	if err := instance(keyB, "iat-store-read"); err != nil {
		return "", err
	}
	if err := waitFor(3); err != nil {
		return "", fmt.Errorf("record without integrity must not be adopted: %w", err)
	}
	return fmt.Sprintf(" registers=%d", atomic.LoadInt32(&registers)), nil
}

// checkDCRFlightUnderYaegi asserts that several instances with the same DCR
// identity and persistence off, the default, register one client between
// them, and that an instance built later (a reload) reuses it.
func checkDCRFlightUnderYaegi() (string, error) {
	var registers int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/register":
			n := atomic.AddInt32(&registers, 1)
			time.Sleep(50 * time.Millisecond) // keep the first registration in flight
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"client_id":     fmt.Sprintf("flight-client-%d", n),
				"client_secret": fmt.Sprintf("flight-secret-%d", n),
			})
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"jwks_uri":               srv.URL + "/jwks",
				"registration_endpoint":  srv.URL + "/register",
			})
		case "/jwks":
			_, _ = w.Write([]byte(`{"keys":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	build := func() (http.Handler, error) {
		cfg := oidc.CreateConfig()
		cfg.ProviderURL = srv.URL
		cfg.ClientSecret = ""
		cfg.CallbackURL = "/oauth2/callback"
		cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
		cfg.DynamicClientRegistration = &oidc.DynamicClientRegistrationConfig{
			Enabled: true,
			ClientMetadata: &oidc.ClientRegistrationMetadata{
				RedirectURIs: []string{srv.URL + "/oauth2/flight"},
			},
		}
		h, err := oidc.New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), cfg, "yaegi-check-dcr-flight")
		if err != nil {
			return nil, fmt.Errorf("New: %w", err)
		}
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		return h, nil
	}
	settle := func() int32 {
		deadline := time.Now().Add(3 * time.Second)
		for atomic.LoadInt32(&registers) == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(500 * time.Millisecond) // let any duplicate registration land
		return atomic.LoadInt32(&registers)
	}

	var handlers []http.Handler
	defer func() {
		for i := 0; i < len(handlers); i++ {
			closeHandler(handlers[i])
		}
	}()
	for i := 0; i < 3; i++ {
		h, err := build()
		if err != nil {
			return "", err
		}
		handlers = append(handlers, h)
	}
	if got := settle(); got != 1 {
		return "", fmt.Errorf("three routes registered %d clients, want 1", got)
	}
	reloaded, err := build()
	if err != nil {
		return "", err
	}
	handlers = append(handlers, reloaded)
	if got := settle(); got != 1 {
		return "", fmt.Errorf("a reloaded instance registered again: %d clients, want 1", got)
	}
	return fmt.Sprintf(" registers=%d", atomic.LoadInt32(&registers)), nil
}

// checkBearerLimitsUnderYaegi drives the bearer admission wait, the shared
// verification limit and the fail-closed answer of a full revocation store.
func checkBearerLimitsUnderYaegi() (string, error) {
	const (
		clientID  = "yaegi-check-bearer-client"
		threshold = 3
		burst     = 20
	)
	defer oidc.ResetUniversalCacheManagerForTesting()
	// An audience other than the client id marks an access token.
	const audience = "yaegi-check-bearer-api"
	idp, token, err := signingIdP(audience, map[string]interface{}{"scope": "api", "nonce": nil})
	if err != nil {
		return "", err
	}
	defer idp.Close()

	cfg := oidc.CreateConfig()
	cfg.ProviderURL = idp.URL
	cfg.ClientID = clientID
	cfg.ClientSecret = "yaegi-check-bearer-secret"
	cfg.Audience = audience
	cfg.CallbackURL = "/oauth2/callback"
	cfg.SessionEncryptionKey = "0123456789abcdef0123456789abcdef"
	cfg.EnableBearerAuth = true
	cfg.BearerFailureThreshold = threshold
	cfg.RateLimit = 10

	h, err := newCheckHandler(cfg, "yaegi-check-bearer")
	if err != nil {
		return "", err
	}
	defer closeHandler(h)

	status := func(source, bearer string) int {
		req := httptest.NewRequest("GET", "/api", nil)
		req.RemoteAddr = source + ":1234"
		req.Header.Set("Authorization", "Bearer "+bearer)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw.Code
	}
	// A valid header and payload with a foreign signature.
	forged := token[:strings.LastIndex(token, ".")+1] + "Zm9yZ2Vk"

	var wg sync.WaitGroup
	codes := make([]int, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			codes[n] = status("203.0.113.5", forged)
		}(i)
	}
	wg.Wait()
	verified := 0
	for _, code := range codes {
		if code == http.StatusUnauthorized {
			verified++
		}
	}
	if verified != threshold {
		return "", fmt.Errorf("concurrent forged tokens verified = %d, want %d", verified, threshold)
	}
	for i := 0; i < 30; i++ {
		status(fmt.Sprintf("198.51.100.%d", i), forged)
	}
	if code := status("192.0.2.1", token); code != http.StatusOK {
		return "", fmt.Errorf("valid token after forged flood = %d, want 200", code)
	}

	blacklist := oidc.GetGlobalCacheManager(nil).GetSharedTokenBlacklist()
	blacklist.SetMaxSize(1)
	blacklist.Set("first", true, time.Hour)
	blacklist.Set("second", true, time.Hour)
	if code := status("192.0.2.1", token); code != http.StatusUnauthorized {
		return "", fmt.Errorf("token with a full revocation store = %d, want 401", code)
	}
	return "", nil
}
