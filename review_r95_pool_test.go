package traefikoidc

import (
	"crypto/x509"
	"testing"
)

// At the pool's client cap, a new TLS config still gets a configured transport, not nil (which
// would drop RootCAs and skip-verify).
func TestSharedTransportPoolAtCapPreservesTLS(t *testing.T) {
	pool := &SharedTransportPool{
		transports:  make(map[string]*sharedTransport),
		maxClients:  2,
		maxConns:    20,
		clientCount: 0,
	}

	// Fill the cap of 2.
	configA := HTTPClientConfig{}
	configB := HTTPClientConfig{RootCAs: x509.NewCertPool()}
	pool.GetOrCreateTransport(configA)
	pool.GetOrCreateTransport(configB)

	// A third TLS config at the cap.
	configC := HTTPClientConfig{InsecureSkipVerify: true} //nolint:gosec // test-only: asserts skip-verify survives at cap
	tr := pool.GetOrCreateTransport(configC)
	if tr == nil {
		t.Fatal("GetOrCreateTransport returned nil at the client cap; TLS config would be silently dropped")
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("at-cap transport must preserve the requested InsecureSkipVerify setting")
	}
}
