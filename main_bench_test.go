package traefikoidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func BenchmarkOIDCMiddleware(b *testing.B) {
	t := &testing.T{}
	ts := NewTestSuite(t)
	ts.Setup()
	ts.token = "valid.jwt.token"

	ts.tOidc.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	server := httptest.NewServer(ts.tOidc.next)
	defer server.Close()

	client := &http.Client{}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		req, err := http.NewRequest("GET", server.URL, nil)
		if err != nil {
			b.Fatal(err)
		}

		req.Header.Set("Authorization", "Bearer "+ts.token)

		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}

		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			b.Errorf("Unexpected status code: got %v, want %v", resp.StatusCode, http.StatusOK)
		}
	}
}
