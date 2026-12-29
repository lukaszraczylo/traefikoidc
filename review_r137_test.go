package traefikoidc

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Request-path readers must snapshot the client credentials under metadataMu.RLock, since DCR
// rewrites them at runtime. Needs -race.
func TestClientCredentials_NoDataRaceWithDCRWrite(t *testing.T) {
	// Only meaningful under -race.
	ts := NewTestSuite(t)
	ts.Setup()
	oidc := ts.tOidc

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Writer mimics performDynamicClientRegistration.
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			oidc.metadataMu.Lock()
			oidc.clientID = fmt.Sprintf("rw-%d", i%3)
			oidc.clientSecret = fmt.Sprintf("sec-%d", i%3)
			oidc.audience = fmt.Sprintf("aud-%d", i%3)
			oidc.metadataMu.Unlock()
			i++
		}
	}()

	// Request-path readers of the credentials.
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// buildAuthURL reads clientID and audience.
				_ = oidc.buildAuthURL("https://app.example.com/callback", "state", "nonce", "")
			}
		}()
	}

	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}
