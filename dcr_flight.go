package traefikoidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
)

// dcrFlight serializes registration for one client identity and keeps the
// last valid response. Traefik builds one instance per route and rebuilds
// them on every reload, so without it each instance registers its own client.
type dcrFlight struct {
	resp *ClientRegistrationResponse // guarded by holding turn
	turn chan struct{}               // capacity 1: a send takes the turn, a receive gives it back
}

// acquire waits for the flight's turn or for ctx to end, so a waiter is not
// stuck behind a slow registration past its own deadline.
func (f *dcrFlight) acquire(ctx context.Context) error {
	select {
	case f.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *dcrFlight) release() { <-f.turn }

var (
	dcrFlights   = map[string]*dcrFlight{}
	dcrFlightsMu sync.Mutex
)

// dcrFlightFor returns the process-wide flight for key, creating it on first use.
func dcrFlightFor(key string) *dcrFlight {
	dcrFlightsMu.Lock()
	defer dcrFlightsMu.Unlock()
	f := dcrFlights[key]
	if f == nil {
		f = &dcrFlight{turn: make(chan struct{}, 1)}
		dcrFlights[key] = f
	}
	return f
}

// resetDCRFlights forgets every shared registration. Tests only.
func resetDCRFlights() {
	dcrFlightsMu.Lock()
	dcrFlights = map[string]*dcrFlight{}
	dcrFlightsMu.Unlock()
}

// dcrFlightKey identifies a client: the storage key, the endpoint, the
// initial access token and the integrity key. Instances that differ in any
// of these keep separate clients, as their persisted records would.
func dcrFlightKey(storageKey, endpoint, initialAccessToken string, integrityKey []byte) string {
	h := sha256.New()
	var n [8]byte
	for _, part := range [][]byte{[]byte(storageKey), []byte(endpoint), []byte(initialAccessToken), integrityKey} {
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sameDCRClient reports whether a and b carry the same client credentials.
func sameDCRClient(a, b *ClientRegistrationResponse) bool {
	if a == nil || b == nil {
		return false
	}
	return a.ClientID == b.ClientID && hmac.Equal([]byte(a.ClientSecret), []byte(b.ClientSecret))
}
