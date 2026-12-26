package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func bearerFrom(s secPlugin, remote, token string) int {
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api", nil)
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	s.TraefikOidc.ServeHTTP(rr, req)
	return rr.Code
}

func TestForgedBearerTokensDoNotDrainVerificationLimiter(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) {
		bearerConfig(c)
		c.RateLimit = MinRateLimit
	})
	for i := 0; i < 5*MinRateLimit; i++ {
		bearerFrom(s, floodAddr(i), forgedToken(p, "k", i))
	}
	if r, hit := s.do(http.MethodGet, "/api", nil, bearer(p.accessToken(t))); !hit {
		t.Fatalf("valid bearer after forged flood: status %d", r.Code)
	}
}

func TestBearerPenaltyHoldsUnderConcurrentRequests(t *testing.T) {
	const threshold, requests = 5, 60
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) {
		bearerConfig(c)
		c.BearerFailureThreshold = threshold
		c.RateLimit = 1000
	})
	var (
		wg       sync.WaitGroup
		start    = make(chan struct{})
		mu       sync.Mutex
		verified int
	)
	for i := 0; i < requests; i++ {
		wg.Add(1)
		token := forgedToken(p, "unknown-kid", i)
		go func() {
			defer wg.Done()
			<-start
			if bearerFrom(s, "203.0.113.5:999", token) == http.StatusUnauthorized {
				mu.Lock()
				verified++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if verified > threshold {
		t.Fatalf("%d concurrent forged tokens were verified, threshold %d", verified, threshold)
	}
}

// More distinct valid tokens than the threshold arrive at once from one
// address, as behind a load balancer. None may be refused.
func TestBearerConcurrentValidTokensFromOneSourceAllPass(t *testing.T) {
	const threshold, requests = 3, 30
	p := newSecIdP(t)
	s := newSecPlugin(t, p, func(c *Config) {
		bearerConfig(c)
		c.BearerFailureThreshold = threshold
		c.RateLimit = 1000
	})
	tokens := make([]string, requests)
	for i := range tokens {
		tokens[i] = p.accessToken(t)
	}
	codes := make([]int, requests)
	var wg sync.WaitGroup
	for i := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = bearerFrom(s, "203.0.113.6:999", tokens[i])
		}()
	}
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, code)
		}
	}
}
