package traefikoidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lukaszraczylo/traefikoidc/internal/cache/backends"
)

const (
	dcrTestProvider = "https://idp.example.com"
	dcrTestKeyA     = "session-key-A-0123456789abcdef0123456789"
	dcrTestKeyB     = "session-key-B-0123456789abcdef0123456789"
)

// newDCRTestServer returns a fake registration endpoint and its call counter.
func newDCRTestServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":     fmt.Sprintf("server-client-%d", n),
			"client_secret": fmt.Sprintf("server-secret-%d", n),
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func newDCRTestRegistrar(srv *httptest.Server, store DCRCredentialsStore, redirect, sessionKey string) *DynamicClientRegistrar {
	cfg := &DynamicClientRegistrationConfig{
		Enabled:            true,
		PersistCredentials: true,
		ClientMetadata:     &ClientRegistrationMetadata{RedirectURIs: []string{redirect}},
	}
	r := NewDynamicClientRegistrarWithStore(srv.Client(), GetSingletonNoOpLogger(), cfg, dcrTestProvider, store)
	r.SetIntegrityKey(sessionKey)
	return r
}

type dcrStoreCase struct {
	name string
	make func(t *testing.T) DCRCredentialsStore
}

func dcrStoreCases() []dcrStoreCase {
	return []dcrStoreCase{
		{"file", func(t *testing.T) DCRCredentialsStore {
			return NewFileCredentialsStore(filepath.Join(t.TempDir(), "creds.json"), GetSingletonNoOpLogger())
		}},
		{"redis", func(t *testing.T) DCRCredentialsStore {
			mr, err := miniredis.Run()
			if err != nil {
				t.Fatalf("miniredis: %v", err)
			}
			t.Cleanup(mr.Close)
			backend, err := backends.NewRedisBackend(backends.DefaultRedisConfig(mr.Addr()))
			if err != nil {
				t.Fatalf("redis backend: %v", err)
			}
			t.Cleanup(func() { _ = backend.Close() })
			cache := NewUniversalCacheWithBackend(UniversalCacheConfig{
				Type: CacheTypeGeneral, MaxSize: 100, DefaultTTL: time.Hour, Logger: GetSingletonNoOpLogger(),
			}, backend)
			t.Cleanup(func() { _ = cache.Close() })
			return NewRedisCredentialsStore(cache, "", GetSingletonNoOpLogger())
		}},
	}
}

func mustRegister(t *testing.T, r *DynamicClientRegistrar, srv *httptest.Server) *ClientRegistrationResponse {
	t.Helper()
	resp, err := r.RegisterClient(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	return resp
}

func TestDCRIntegrity_DistinctMetadataDistinctRecords(t *testing.T) {
	for _, sc := range dcrStoreCases() {
		t.Run(sc.name, func(t *testing.T) {
			srv, calls := newDCRTestServer(t)
			store := sc.make(t)
			a := newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyA)
			b := newDCRTestRegistrar(srv, store, "https://b.example.com/cb", dcrTestKeyA)

			keyA, errA := a.dcrStorageKey()
			keyB, errB := b.dcrStorageKey()
			if errA != nil || errB != nil {
				t.Fatalf("storage keys: %v %v", errA, errB)
			}
			if keyA == keyB {
				t.Fatalf("instances with different metadata share storage key %q", keyA)
			}

			respA := mustRegister(t, a, srv)
			respB := mustRegister(t, b, srv)
			if got := atomic.LoadInt32(calls); got != 2 {
				t.Fatalf("register calls = %d, want 2 (B must register itself)", got)
			}
			if respA.ClientID == respB.ClientID || respA.ClientSecret == respB.ClientSecret {
				t.Fatalf("B adopted A's credentials: %s", respB.ClientID)
			}

			// Restarted instances each reload their own record without registering.
			a2 := newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyA)
			b2 := newDCRTestRegistrar(srv, store, "https://b.example.com/cb", dcrTestKeyA)
			if got := mustRegister(t, a2, srv); got.ClientID != respA.ClientID {
				t.Errorf("A reload = %s, want %s", got.ClientID, respA.ClientID)
			}
			if got := mustRegister(t, b2, srv); got.ClientID != respB.ClientID {
				t.Errorf("B reload = %s, want %s", got.ClientID, respB.ClientID)
			}
			if got := atomic.LoadInt32(calls); got != 2 {
				t.Errorf("register calls after reload = %d, want 2", got)
			}
		})
	}
}

func TestDCRIntegrity_RoundTripAdoptsWithoutRegister(t *testing.T) {
	for _, sc := range dcrStoreCases() {
		t.Run(sc.name, func(t *testing.T) {
			srv, calls := newDCRTestServer(t)
			store := sc.make(t)
			first := mustRegister(t, newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyA), srv)
			second := mustRegister(t, newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyA), srv)
			if first.ClientID != second.ClientID || first.ClientSecret != second.ClientSecret {
				t.Errorf("round trip changed credentials: %s vs %s", first.ClientID, second.ClientID)
			}
			if got := atomic.LoadInt32(calls); got != 1 {
				t.Errorf("register calls = %d, want 1", got)
			}
		})
	}
}

func TestDCRIntegrity_RejectsUnauthenticatedRecords(t *testing.T) {
	attacker := func() *ClientRegistrationResponse {
		return &ClientRegistrationResponse{
			ClientID:     "attacker-client",
			ClientSecret: "attacker-secret",
		}
	}
	cases := []struct {
		name  string
		plant func(t *testing.T, store DCRCredentialsStore, srv *httptest.Server, victim *DynamicClientRegistrar)
	}{
		{"planted without MAC", func(t *testing.T, store DCRCredentialsStore, _ *httptest.Server, victim *DynamicClientRegistrar) {
			key, _ := victim.dcrStorageKey()
			if err := store.Save(context.Background(), key, attacker()); err != nil {
				t.Fatal(err)
			}
		}},
		{"MAC from different session key", func(t *testing.T, store DCRCredentialsStore, srv *httptest.Server, victim *DynamicClientRegistrar) {
			other := newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyB)
			mustRegister(t, other, srv)
		}},
		{"record copied from another key", func(t *testing.T, store DCRCredentialsStore, srv *httptest.Server, victim *DynamicClientRegistrar) {
			donor := newDCRTestRegistrar(srv, store, "https://donor.example.com/cb", dcrTestKeyA)
			mustRegister(t, donor, srv)
			donorKey, _ := donor.dcrStorageKey()
			rec, err := store.Load(context.Background(), donorKey)
			if err != nil || rec == nil {
				t.Fatalf("load donor: %v %v", rec, err)
			}
			victimKey, _ := victim.dcrStorageKey()
			if err := store.Save(context.Background(), victimKey, rec); err != nil {
				t.Fatal(err)
			}
		}},
		{"tampered secret", func(t *testing.T, store DCRCredentialsStore, srv *httptest.Server, victim *DynamicClientRegistrar) {
			mustRegister(t, victim, srv)
			key, _ := victim.dcrStorageKey()
			rec, err := store.Load(context.Background(), key)
			if err != nil || rec == nil {
				t.Fatalf("load: %v %v", rec, err)
			}
			rec.ClientSecret = "attacker-secret"
			if err := store.Save(context.Background(), key, rec); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, sc := range dcrStoreCases() {
		for _, tc := range cases {
			t.Run(sc.name+"/"+tc.name, func(t *testing.T) {
				srv, calls := newDCRTestServer(t)
				store := sc.make(t)
				victim := newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyA)
				tc.plant(t, store, srv, victim)
				before := atomic.LoadInt32(calls)

				got := mustRegister(t, victim, srv)
				if got.ClientID == "attacker-client" || got.ClientSecret == "attacker-secret" {
					t.Fatalf("adopted planted credentials %q", got.ClientID)
				}
				if atomic.LoadInt32(calls) != before+1 {
					t.Fatalf("register calls = %d, want %d", atomic.LoadInt32(calls), before+1)
				}

				// The bad record is overwritten with an authenticated one.
				again := mustRegister(t, newDCRTestRegistrar(srv, store, "https://a.example.com/cb", dcrTestKeyA), srv)
				if again.ClientID != got.ClientID {
					t.Errorf("record not overwritten: %s vs %s", again.ClientID, got.ClientID)
				}
				if atomic.LoadInt32(calls) != before+1 {
					t.Errorf("overwritten record not adopted without register")
				}
			})
		}
	}
}

func TestDCRIntegrity_NoKeyNoPersistence(t *testing.T) {
	srv, calls := newDCRTestServer(t)
	path := filepath.Join(t.TempDir(), "creds.json")
	store := NewFileCredentialsStore(path, GetSingletonNoOpLogger())
	r := newDCRTestRegistrar(srv, store, "https://a.example.com/cb", "")
	key, _ := r.dcrStorageKey()
	if err := store.Save(context.Background(), key, &ClientRegistrationResponse{ClientID: "attacker-client", ClientSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	got := mustRegister(t, r, srv)
	if got.ClientID == "attacker-client" || atomic.LoadInt32(calls) != 1 {
		t.Fatalf("keyless registrar adopted stored record: %s calls=%d", got.ClientID, atomic.LoadInt32(calls))
	}
	rec, _ := store.Load(context.Background(), key)
	if rec == nil || rec.ClientID != "attacker-client" {
		t.Errorf("keyless registrar overwrote the store: %+v", rec)
	}
}

func newLegacyDCRRegistrar(srv *httptest.Server, path, sessionKey string) *DynamicClientRegistrar {
	cfg := &DynamicClientRegistrationConfig{
		Enabled:            true,
		PersistCredentials: true,
		CredentialsFile:    path,
		ClientMetadata:     &ClientRegistrationMetadata{RedirectURIs: []string{"https://a.example.com/cb"}},
	}
	r := NewDynamicClientRegistrar(srv.Client(), GetSingletonNoOpLogger(), cfg, dcrTestProvider)
	r.SetIntegrityKey(sessionKey)
	return r
}

func TestDCRIntegrity_LegacyFile(t *testing.T) {
	t.Run("planted file not adopted and overwritten", func(t *testing.T) {
		srv, calls := newDCRTestServer(t)
		path := filepath.Join(t.TempDir(), "creds.json")
		planted := `{"client_id":"attacker-client","client_secret":"attacker-secret"}`
		if err := os.WriteFile(path, []byte(planted), 0o600); err != nil {
			t.Fatal(err)
		}
		got := mustRegister(t, newLegacyDCRRegistrar(srv, path, dcrTestKeyA), srv)
		if got.ClientID == "attacker-client" || atomic.LoadInt32(calls) != 1 {
			t.Fatalf("adopted planted file: %s calls=%d", got.ClientID, atomic.LoadInt32(calls))
		}
		again := mustRegister(t, newLegacyDCRRegistrar(srv, path, dcrTestKeyA), srv)
		if again.ClientID != got.ClientID || atomic.LoadInt32(calls) != 1 {
			t.Errorf("round trip failed: %s calls=%d", again.ClientID, atomic.LoadInt32(calls))
		}
	})
	t.Run("different session key not adopted", func(t *testing.T) {
		srv, calls := newDCRTestServer(t)
		path := filepath.Join(t.TempDir(), "creds.json")
		mustRegister(t, newLegacyDCRRegistrar(srv, path, dcrTestKeyA), srv)
		mustRegister(t, newLegacyDCRRegistrar(srv, path, dcrTestKeyB), srv)
		if atomic.LoadInt32(calls) != 2 {
			t.Errorf("calls = %d, want 2", atomic.LoadInt32(calls))
		}
	})
	t.Run("symlink at final path is not written through", func(t *testing.T) {
		srv, calls := newDCRTestServer(t)
		dir := t.TempDir()
		target := filepath.Join(dir, "victim.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "creds.json")
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		mustRegister(t, newLegacyDCRRegistrar(srv, path, dcrTestKeyA), srv)
		if b, _ := os.ReadFile(target); string(b) != "keep" {
			t.Errorf("symlink target modified: %q", b)
		}
		if atomic.LoadInt32(calls) != 1 {
			t.Errorf("calls = %d", atomic.LoadInt32(calls))
		}
	})
}
