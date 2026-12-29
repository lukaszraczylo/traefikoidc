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

	// 0 (createTransport's default) must be equivalent to explicit TLS1.2.
	if !p.tlsMatches(TransportConfig{}, TransportConfig{MinTLSVersion: tls.VersionTLS12}) {
		t.Fatal("zero and explicit TLS1.2 minimum must match after normalization")
	}

	// Differing verification posture must never match.
	if p.tlsMatches(
		TransportConfig{InsecureSkipVerify: true},
		TransportConfig{InsecureSkipVerify: false},
	) {
		t.Fatal("configs differing in InsecureSkipVerify must not match")
	}

	// Differing minimum TLS version must never match.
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

	// Strict TLS1.2 caller must NOT reuse the insecure or TLS1.3 peers.
	if tr := p.getExistingTransport(TransportConfig{MinTLSVersion: tls.VersionTLS12}); tr != nil {
		t.Fatal("strict-verifying caller received a mismatched pooled transport")
	}

	// Insecure caller matches the insecure peer and reuses it.
	if tr := p.getExistingTransport(TransportConfig{InsecureSkipVerify: true, MinTLSVersion: tls.VersionTLS12}); tr == nil {
		t.Fatal("insecure caller should reuse the insecure pooled transport")
	}

	// TLS1.3 verifying caller matches the TLS1.3 peer.
	if tr := p.getExistingTransport(TransportConfig{MinTLSVersion: tls.VersionTLS13}); tr == nil {
		t.Fatal("TLS1.3 caller should reuse the TLS1.3 verifying transport")
	}
}
