package traefikoidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newEphemeralDCRRegistrar builds a registrar with persistence off, the
// documented default, so only the in-process flight can share a client.
func newEphemeralDCRRegistrar(srv *httptest.Server, redirect, sessionKey, iat string) *DynamicClientRegistrar {
	cfg := &DynamicClientRegistrationConfig{
		Enabled:            true,
		InitialAccessToken: iat,
		ClientMetadata:     &ClientRegistrationMetadata{RedirectURIs: []string{redirect}},
	}
	r := NewDynamicClientRegistrar(srv.Client(), GetSingletonNoOpLogger(), cfg, dcrTestProvider)
	r.SetIntegrityKey(sessionKey)
	return r
}

func isolateDCRFlights(t *testing.T) {
	t.Helper()
	resetDCRFlights()
	t.Cleanup(resetDCRFlights)
}

func TestDCRFlight_ConcurrentInstancesRegisterOnce(t *testing.T) {
	isolateDCRFlights(t)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		time.Sleep(20 * time.Millisecond) // widen the race window
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":     fmt.Sprintf("client-%d", n),
			"client_secret": fmt.Sprintf("secret-%d", n),
		})
	}))
	t.Cleanup(srv.Close)

	const routes = 8
	ids := make([]string, routes)
	var wg sync.WaitGroup
	for i := 0; i < routes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, "")
			resp, err := r.RegisterClient(context.Background(), srv.URL)
			if err != nil {
				t.Errorf("RegisterClient: %v", err)
				return
			}
			ids[i] = resp.ClientID
		}(i)
	}
	wg.Wait()

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("registrations = %d, want 1", got)
	}
	for i, id := range ids {
		if id != "client-1" {
			t.Fatalf("route %d got client %q, want client-1", i, id)
		}
	}
}

func TestDCRFlight_ReloadReusesClient(t *testing.T) {
	isolateDCRFlights(t)
	srv, calls := newDCRTestServer(t)

	first := mustRegister(t, newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, ""), srv)
	reloaded := mustRegister(t, newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, ""), srv)

	if got := atomic.LoadInt32(calls); got != 1 {
		t.Fatalf("registrations = %d, want 1", got)
	}
	if reloaded.ClientID != first.ClientID || reloaded.ClientSecret != first.ClientSecret {
		t.Fatalf("reload got %q, want %q", reloaded.ClientID, first.ClientID)
	}
}

func TestDCRFlight_DistinctIdentitiesKeepSeparateClients(t *testing.T) {
	cases := []struct {
		name       string
		redirect   string
		sessionKey string
		iat        string
	}{
		{"different client metadata", "https://b.example.com/cb", dcrTestKeyA, ""},
		{"different session key", "https://a.example.com/cb", dcrTestKeyB, ""},
		{"different initial access token", "https://a.example.com/cb", dcrTestKeyA, "iat-2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateDCRFlights(t)
			srv, calls := newDCRTestServer(t)
			base := mustRegister(t, newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, ""), srv)
			other := mustRegister(t, newEphemeralDCRRegistrar(srv, tc.redirect, tc.sessionKey, tc.iat), srv)

			if got := atomic.LoadInt32(calls); got != 2 {
				t.Fatalf("registrations = %d, want 2", got)
			}
			if other.ClientID == base.ClientID {
				t.Fatalf("instances share client %q", base.ClientID)
			}
		})
	}

	t.Run("different endpoint", func(t *testing.T) {
		isolateDCRFlights(t)
		srvA, callsA := newDCRTestServer(t)
		srvB, callsB := newDCRTestServer(t)
		mustRegister(t, newEphemeralDCRRegistrar(srvA, "https://a.example.com/cb", dcrTestKeyA, ""), srvA)
		mustRegister(t, newEphemeralDCRRegistrar(srvB, "https://a.example.com/cb", dcrTestKeyA, ""), srvB)
		if atomic.LoadInt32(callsA) != 1 || atomic.LoadInt32(callsB) != 1 {
			t.Fatalf("registrations = %d/%d, want 1/1", atomic.LoadInt32(callsA), atomic.LoadInt32(callsB))
		}
	})
}

func TestDCRFlight_ExpiringClientIsNotShared(t *testing.T) {
	isolateDCRFlights(t)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                fmt.Sprintf("client-%d", n),
			"client_secret":            "secret",
			"client_secret_expires_at": time.Now().Add(time.Minute).Unix(), // inside the 5 min margin
		})
	}))
	t.Cleanup(srv.Close)

	mustRegister(t, newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, ""), srv)
	second := mustRegister(t, newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, ""), srv)

	if got := atomic.LoadInt32(&calls); got != 2 || second.ClientID != "client-2" {
		t.Fatalf("registrations = %d, client = %q; want 2, client-2", got, second.ClientID)
	}
}

func TestDCRFlight_HolderCanForceReplacement(t *testing.T) {
	isolateDCRFlights(t)
	srv, calls := newDCRTestServer(t)
	r := newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, "")

	first := mustRegister(t, r, srv)
	second := mustRegister(t, r, srv)
	if atomic.LoadInt32(calls) != 2 || second.ClientID == first.ClientID {
		t.Fatalf("registrations = %d, clients %q/%q; want a replacement", atomic.LoadInt32(calls), first.ClientID, second.ClientID)
	}

	// Another instance now adopts the replacement, not the first client.
	adopted := mustRegister(t, newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, ""), srv)
	if adopted.ClientID != second.ClientID || atomic.LoadInt32(calls) != 2 {
		t.Fatalf("adopted %q after %d registrations, want %q after 2", adopted.ClientID, atomic.LoadInt32(calls), second.ClientID)
	}
}

func TestSameDCRClient(t *testing.T) {
	a := &ClientRegistrationResponse{ClientID: "id", ClientSecret: "s"}
	cases := []struct {
		name string
		x, y *ClientRegistrationResponse
		want bool
	}{
		{"same", a, &ClientRegistrationResponse{ClientID: "id", ClientSecret: "s"}, true},
		{"other secret", a, &ClientRegistrationResponse{ClientID: "id", ClientSecret: "t"}, false},
		{"other id", a, &ClientRegistrationResponse{ClientID: "id2", ClientSecret: "s"}, false},
		{"nil left", nil, a, false},
		{"nil right", a, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameDCRClient(tc.x, tc.y); got != tc.want {
				t.Fatalf("sameDCRClient = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDCRFlight_WaiterHonoursContext(t *testing.T) {
	isolateDCRFlights(t)
	entered := make(chan struct{})
	unblock := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-unblock
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": "slow", "client_secret": "s"})
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
	})

	holderDone := make(chan error, 1)
	go func() {
		_, err := newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, "").RegisterClient(context.Background(), srv.URL)
		holderDone <- err
	}()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := newEphemeralDCRRegistrar(srv, "https://a.example.com/cb", dcrTestKeyA, "").RegisterClient(ctx, srv.URL)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter err = %v, want context.DeadlineExceeded", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("waiter blocked %v behind the holder", waited)
	}

	close(unblock)
	if err := <-holderDone; err != nil {
		t.Fatalf("holder: %v", err)
	}
}
