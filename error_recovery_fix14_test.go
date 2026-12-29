package traefikoidc

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
)

// A single-use operation (code exchange, refresh) must not be retried after any HTTP response,
// even if the response body contains a retryable substring such as "connection refused". Resending
// consumed input causes invalid_grant or refresh-token-family revocation.
func TestExecuteSingleUseWithContextNeverRetriesAfterHTTPResponse(t *testing.T) {
	re := NewRetryExecutor(RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1,
		MaxDelay:      1,
		BackoffFactor: 1,
	}, NewLogger("error"))

	calls := 0
	err := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		return &HTTPError{
			StatusCode: 500,
			Message:    "token endpoint returned status 500: {\"error\":\"server_error\",\"detail\":\"upstream: connection refused\"}",
		}
	})

	if err == nil {
		t.Fatal("expected the HTTPError to be returned")
	}
	if calls != 1 {
		t.Fatalf("fn called %d times, want 1: an HTTP response proves the request was already sent and must never be retried for a single-use operation", calls)
	}
}

// A dial failure proves the request never reached the server, so it is still retried.
func TestExecuteSingleUseWithContextStillRetriesRealDialError(t *testing.T) {
	re := NewRetryExecutor(RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1,
		MaxDelay:      1,
		BackoffFactor: 1,
	}, NewLogger("error"))

	calls := 0
	err := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		if calls == 1 {
			return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		}
		return nil
	})

	if err != nil {
		t.Fatalf("expected the retried call to succeed, got: %v", err)
	}
	if calls != 2 {
		t.Fatalf("fn called %d times, want 2: a real dial error must still be retried", calls)
	}
}

// isNeverSentError matches a *net.OpError only for Op "dial" or "proxyconnect". A read or write
// error can happen after the IdP got the request.
func TestExecuteSingleUseWithContextNeverRetriesPostSendOpError(t *testing.T) {
	re := NewRetryExecutor(RetryConfig{
		MaxAttempts:   3,
		InitialDelay:  1,
		MaxDelay:      1,
		BackoffFactor: 1,
	}, NewLogger("error"))

	calls := 0
	err := re.ExecuteSingleUseWithContext(context.Background(), func() error {
		calls++
		return &net.OpError{Op: "read", Net: "tcp", Err: syscall.EHOSTUNREACH}
	})

	if err == nil {
		t.Fatal("expected the OpError to be returned")
	}
	if calls != 1 {
		t.Fatalf("fn called %d times, want 1: a post-send (read/write) OpError must not be retried for a single-use operation", calls)
	}
}
