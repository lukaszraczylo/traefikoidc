package pool

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"
)

// tlsMatches compares certificate verification and minimum version, with 0 as
// TLS 1.2.
func TestTransportPool_TLSMatchesNormalizesDefault(t *testing.T) {
	p := &TransportPool{}

	if !p.tlsMatches(TransportConfig{}, TransportConfig{MinTLSVersion: tls.VersionTLS12}) {
		t.Fatal("zero and explicit TLS1.2 minimum must match after normalization")
	}

	if p.tlsMatches(
		TransportConfig{InsecureSkipVerify: true},
		TransportConfig{InsecureSkipVerify: false},
	) {
		t.Fatal("configs differing in InsecureSkipVerify must not match")
	}

	if p.tlsMatches(
		TransportConfig{MinTLSVersion: tls.VersionTLS12},
		TransportConfig{MinTLSVersion: tls.VersionTLS13},
	) {
		t.Fatal("configs differing in MinTLSVersion must not match")
	}
}

// A verifying caller must never get an InsecureSkipVerify transport at the cap.
func TestTransportPool_NoTLSMismatchReuse(t *testing.T) {
	p := &TransportPool{
		transports: map[string]*sharedTransport{
			"insecure": {
				transport: &http.Transport{},
				config:    TransportConfig{InsecureSkipVerify: true, MinTLSVersion: tls.VersionTLS12},
				refCount:  0,
				lastUsed:  time.Now(),
			},
			"verifyTLS13": {
				transport: &http.Transport{},
				config:    TransportConfig{InsecureSkipVerify: false, MinTLSVersion: tls.VersionTLS13},
				refCount:  0,
				lastUsed:  time.Now(),
			},
		},
		maxConns:   20,
		maxClients: 100,
	}

	// A strict TLS 1.2 caller must not reuse the insecure or TLS 1.3 peer.
	if tr := p.getExistingTransport(TransportConfig{MinTLSVersion: tls.VersionTLS12}); tr != nil {
		t.Fatal("strict-verifying caller received a mismatched pooled transport")
	}

	if tr := p.getExistingTransport(TransportConfig{InsecureSkipVerify: true, MinTLSVersion: tls.VersionTLS12}); tr == nil {
		t.Fatal("insecure caller should reuse the insecure pooled transport")
	}

	if tr := p.getExistingTransport(TransportConfig{MinTLSVersion: tls.VersionTLS13}); tr == nil {
		t.Fatal("TLS1.3 caller should reuse the TLS1.3 verifying transport")
	}
}
