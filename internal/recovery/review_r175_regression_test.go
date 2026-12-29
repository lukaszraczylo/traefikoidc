package recovery

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// A retryable error wrapped with %w must still be retried.
func TestR175_WrappedRetryableErrorIsRetried(t *testing.T) {
	logger := &mockLogger{}
	executor := NewRetryExecutor(RetryConfig{
		RetryableStatusCodes: []int{500, 503},
	}, logger)

	wrappedHTTP := fmt.Errorf("token exchange failed: %w", &HTTPError{StatusCode: 503, Message: "Service Unavailable"})
	if !executor.isRetryableError(wrappedHTTP) {
		t.Fatal("a wrapped 503 *HTTPError must be retryable (errors.As), old code bailed after one attempt")
	}

	wrappedOIDC := fmt.Errorf("discovery failed: %w", &OIDCError{Code: "temporarily_unavailable", Description: "busy"})
	if !executor.isRetryableError(wrappedOIDC) {
		t.Fatal("a wrapped retryable *OIDCError must be retryable (errors.As)")
	}

	// Wrapped context errors stay non-retryable.
	wrappedCtx := fmt.Errorf("retry canceled: %w", context.Canceled)
	if executor.isRetryableError(wrappedCtx) {
		t.Fatal("a wrapped context.Canceled must remain non-retryable")
	}

	wrapped400 := fmt.Errorf("bad request: %w", &HTTPError{StatusCode: 400, Message: "Bad Request"})
	if executor.isRetryableError(wrapped400) {
		t.Fatal("a wrapped 400 *HTTPError must stay non-retryable")
	}

	_ = errors.New("sentinel")
}
