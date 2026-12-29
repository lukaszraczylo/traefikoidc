package recovery

import (
	"testing"
	"time"
)

// RandomizationFactor over 1 must not give a negative delay.
func TestRetryExecutor_HighRandomizationNoNegativeDelay(t *testing.T) {
	exec := NewRetryExecutor(RetryConfig{
		InitialDelay:        100 * time.Millisecond,
		MaxDelay:            2 * time.Second,
		Multiplier:          2.0,
		RandomizationFactor: 2.5, // > 1: un-fixed code yields negative delays
	}, &mockLogger{})
	for attempt := 1; attempt <= 2000; attempt++ {
		if d := exec.calculateDelay(attempt); d < 0 {
			t.Fatalf("attempt %d produced negative delay %v", attempt, d)
		}
	}
}
