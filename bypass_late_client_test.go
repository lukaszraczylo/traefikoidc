package traefikoidc

import (
	"net/http"
	"testing"
	"time"
)

// With dynamic client registration the client id arrives during provider
// initialization, and a stream that waits for it must still be served.
func TestStreamsWaitForTheRegisteredClientBeforeSessionChecks(t *testing.T) {
	for name, headers := range map[string]map[string]string{"sse": secSSE, "websocket": secWebSocket} {
		t.Run(name, func(t *testing.T) {
			p := newSecIdP(t)
			s := newSecPlugin(t, p, nil)
			jar := s.login(t, p, nil)

			ready := make(chan struct{})
			s.initComplete = ready
			s.metadataMu.Lock()
			clientID := s.clientID
			s.clientID = ""
			s.metadataMu.Unlock()

			done := make(chan int, 1)
			go func() {
				r, hit := s.do(http.MethodGet, "/events", jar.clone(), headers)
				if hit {
					done <- http.StatusOK
					return
				}
				done <- r.Code
			}()
			select {
			case code := <-done:
				t.Fatalf("answered %d before the provider was ready", code)
			case <-time.After(200 * time.Millisecond):
			}
			s.metadataMu.Lock()
			s.clientID = clientID
			s.metadataMu.Unlock()
			close(ready)
			select {
			case code := <-done:
				if code != http.StatusOK {
					t.Errorf("status %d, want 200", code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no answer")
			}
		})
	}
}
