package traefikoidc

import (
	"sync"
	"testing"
)

// GetResourceManager reads the singleton under resourceManagerMutex, so a reset by
// resetResourceManagerForTesting cannot race it. Needs -race.
func TestConcurrentGetResourceManagerVsReset(t *testing.T) {
	var wg sync.WaitGroup

	// readers, like a background task
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				if rm := GetResourceManager(); rm == nil {
					t.Log("GetResourceManager returned nil")
				}
			}
		}()
	}

	// resetter, like resetResourceManagerForTesting
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			resetResourceManagerForTesting()
		}
	}()

	wg.Wait()
}
