package traefikoidc

import (
	"sync"
	"testing"

	"github.com/gorilla/sessions"
)

// The redirect counter methods hold sd.sessionMutex, since other methods write the same map. Run
// with -race.
func TestSessionDataRedirectCountConcurrency(t *testing.T) {
	sd := &SessionData{
		sessionMutex: sync.RWMutex{},
		mainSession:  &sessions.Session{Values: make(map[interface{}]interface{})},
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				sd.IncrementRedirectCount()
				sd.ResetRedirectCount()
				_ = sd.GetRedirectCount()
			}
		}()
	}
	wg.Wait()
}
