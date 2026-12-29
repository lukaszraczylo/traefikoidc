package traefikoidc

// Config.Validate rejects a LogoutURL with query, fragment or relative form (matched by exact path),
// and EnableBearerAuth without Audience or Resource (a clientID audience would accept ID tokens).

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type r134RoundTripper struct {
	roundTrips atomic.Int32
}

func (r *r134RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.roundTrips.Add(1)
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Body:       io.NopCloser(strings.NewReader("{}")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

// RevokeTokenWithProvider reads client credentials under metadataMu, which DCR writes. Run with
// -race.
func TestRevokeTokenWithProvider_NoDataRaceWithDCRCredentialWrite(t *testing.T) {
	rt := &r134RoundTripper{}
	oidc := &TraefikOidc{
		logger:           newNoOpLogger(),
		httpClient:       &http.Client{Transport: rt},
		revocationURL:    "https://provider.example.com/revoke",
		clientID:         "client-id",
		clientSecret:     "client-secret",
		clientAuthMethod: "client_secret_post",
		issuerURL:        "https://provider.example.com",
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			if err := oidc.RevokeTokenWithProvider("tok", "refresh_token"); err != nil {
				t.Errorf("RevokeTokenWithProvider: %v", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			oidc.metadataMu.Lock()
			oidc.clientID = fmt.Sprintf("new-client-%d", i)
			oidc.clientSecret = fmt.Sprintf("new-secret-%d", i)
			oidc.metadataMu.Unlock()
		}
	}()
	wg.Wait()

	if rt.roundTrips.Load() == 0 {
		t.Fatal("expected revocation requests to be sent")
	}
}

func TestValidate_LogoutURL_MustBeBarePath(t *testing.T) {
	cases := []struct {
		name      string
		logoutURL string
		wantErr   bool
	}{
		{"valid bare path", "/logout", false},
		{"empty allowed (defaults to callback+logout)", "", false},
		{"query string breaks exact-match", "/logout?tenant=1", true},
		{"fragment breaks exact-match", "/logout#frag", true},
		{"relative value not a path", "logout", true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			c := r134ValidConfig()
			c.LogoutURL = tt.logoutURL
			err := c.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() with LogoutURL=%q err=%v, wantErr=%v", tt.logoutURL, err, tt.wantErr)
			}
		})
	}
}

func TestValidate_EnableBearerAuthRequiresAudience(t *testing.T) {
	// Standalone Validate() enforces the Audience-or-Resource rule for bearer auth, not only the
	// constructor.
	c := r134ValidConfig()
	c.EnableBearerAuth = true
	c.Audience = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected Validate to require Audience when EnableBearerAuth=true")
	}

	c.Audience = "https://api.example.com"
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid with audience set, got %v", err)
	}
}
