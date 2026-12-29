package pool

import (
	"crypto/tls"
	"testing"
	"time"
)

// Configs differing only in TLS minimum version must not share a transport.
func TestTransportPool_ConfigKeyDistinguishesMinTLSVersion(t *testing.T) {
	p := &TransportPool{
		transports:  make(map[string]*sharedTransport),
		maxConns:    20,
		clientCount: 0,
		maxClients:  100, // high so the at-cap path isn't taken
	}

	cfg12 := TransportConfig{MinTLSVersion: tls.VersionTLS12}
	cfg13 := TransportConfig{MinTLSVersion: tls.VersionTLS13}

	a := p.GetTransport(cfg12)
	b := p.GetTransport(cfg13)

	if a == b {
		t.Fatal("two configs differing only in MinTLSVersion must not share a transport")
	}
	if a.TLSClientConfig == nil || a.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("transport A must use TLS1.2, got %+v", a.TLSClientConfig)
	}
	if b.TLSClientConfig == nil || b.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("transport B must use TLS1.3, got %+v", b.TLSClientConfig)
	}
}

// Configs differing only in a timeout must not share a transport.
func TestTransportPool_ConfigKeyDistinguishesTimeouts(t *testing.T) {
	p := &TransportPool{
		transports:  make(map[string]*sharedTransport),
		maxConns:    20,
		clientCount: 0,
		maxClients:  100,
	}

	cfgFast := TransportConfig{MinTLSVersion: tls.VersionTLS12, DialTimeout: time.Second}
	cfgSlow := TransportConfig{MinTLSVersion: tls.VersionTLS12, DialTimeout: 30 * time.Second}

	a := p.GetTransport(cfgFast)
	b := p.GetTransport(cfgSlow)

	if a == nil || b == nil {
		t.Fatal("both transports must be created")
	}
	if a == b {
		t.Fatal("two configs differing only in DialTimeout must not share a transport")
	}
}
