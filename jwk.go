package traefikoidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// parsedKeysSuffix marks the cache entry of pre-parsed keys for a JWKS URL.
const parsedKeysSuffix = ":parsed"

// parsedJWKS holds decoded keys by kid: parsing per verification is costly under
// Yaegi.
type parsedJWKS struct {
	keys map[string]crypto.PublicKey
}

// JWK represents a JSON Web Key as defined in RFC 7517.
// It can represent different key types including RSA, EC, and symmetric keys.
type JWK struct {
	Kty    string   `json:"kty"`
	Use    string   `json:"use,omitempty"`
	Alg    string   `json:"alg,omitempty"`
	Kid    string   `json:"kid,omitempty"`
	N      string   `json:"n,omitempty"`
	E      string   `json:"e,omitempty"`
	Crv    string   `json:"crv,omitempty"`
	X      string   `json:"x,omitempty"`
	Y      string   `json:"y,omitempty"`
	KeyOps []string `json:"key_ops,omitempty"`
}

// JWKSet represents a set of JSON Web Keys.
// Typically fetched from an OIDC provider's JWKS endpoint.
type JWKSet struct {
	// Keys contains the array of JWK objects
	Keys []JWK `json:"keys"`
}

// JWKCache caches JWKS. Concurrent fetches of one URL share one request
// (inflightFetches), with no lock held over HTTP: under Yaegi each Lock costs
// milliseconds.
type JWKCache struct {
	cache *UniversalCache
	// trust prefixes the cache keys, see tlsTrustID.
	trust           string
	inflightFetches sync.Map // map[jwksURL string]*jwksFetch

	// forceMu guards the refresh timestamps. lastForceRefresh bounds live refreshes on
	// an unknown kid, so bogus kids cannot amplify into upstream fetches.
	forceMu          sync.Mutex
	lastForceRefresh map[string]time.Time
	// lastSignatureRefresh (forceMu) bounds refreshes after signature failures, apart
	// from lastForceRefresh so the first failure after an in-place rotation fetches.
	lastSignatureRefresh map[string]time.Time

	// lastUngatedPickup bounds the immediate refetch in GetPublicKey to once per
	// cooldown.
	lastUngatedPickup map[string]time.Time
}

// jwksFetch is one in-flight fetch; done closes when jwks or err is set.
type jwksFetch struct {
	done chan struct{}
	jwks *JWKSet
	err  error
}

// JWKCacheInterface defines the contract for JWK caching implementations.
type JWKCacheInterface interface {
	GetJWKS(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKSet, error)
	GetPublicKey(ctx context.Context, jwksURL, kid string, httpClient *http.Client) (crypto.PublicKey, error)
	getPublicKeyFresh(ctx context.Context, jwksURL, kid string, httpClient *http.Client) (crypto.PublicKey, error)
	Cleanup()
	Close()
}

// NewJWKCache creates a new JWK cache using the global cache manager
func NewJWKCache() *JWKCache {
	manager := GetUniversalCacheManager(nil)
	return &JWKCache{
		cache:                manager.GetJWKCache(),
		lastForceRefresh:     make(map[string]time.Time),
		lastSignatureRefresh: make(map[string]time.Time),
	}
}

// GetJWKS retrieves JWKS from cache or fetches from the remote URL if not cached.
//
// Cached locally only: after a JSON round trip through a distributed backend the
// type assertion fails and every request refetches.
func (c *JWKCache) GetJWKS(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKSet, error) {
	// Fast path: cache hit.
	if cachedValue, found := c.cache.GetLocal(c.trust + jwksURL); found {
		if jwks, ok := cachedValue.(*JWKSet); ok {
			return jwks, nil
		}
	}

	// Singleflight per URL: later callers wait for the first.
	candidate := &jwksFetch{done: make(chan struct{})}
	if existing, loaded := c.inflightFetches.LoadOrStore(jwksURL, candidate); loaded {
		f, _ := existing.(*jwksFetch)
		select {
		case <-f.done:
			return f.jwks, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	// Publish the result and remove the in-flight entry before waiters unblock.
	defer func() {
		c.inflightFetches.Delete(jwksURL)
		close(candidate.done)
	}()

	// Another fetch may have finished meanwhile.
	if cachedValue, found := c.cache.GetLocal(c.trust + jwksURL); found {
		if jwks, ok := cachedValue.(*JWKSet); ok {
			candidate.jwks = jwks
			return jwks, nil
		}
	}

	jwks, err := fetchJWKS(ctx, jwksURL, httpClient)
	if err != nil {
		candidate.err = err
		return nil, err
	}
	if len(jwks.Keys) == 0 {
		candidate.err = fmt.Errorf("JWKS response contains no keys")
		return nil, candidate.err
	}

	_ = c.cache.SetLocal(c.trust+jwksURL, jwks, 1*time.Hour) // Safe to ignore: cache failures are non-critical

	candidate.jwks = jwks
	return jwks, nil
}

// jwksForceRefreshCooldown bounds forced fetches for unknown kids, so a flood of
// bogus kids cannot flood the IdP.
const jwksForceRefreshCooldown = 30 * time.Second

// jwksFailureCooldown is the shorter retry delay after a failed fetch: it still
// shields a failing IdP and recovers quickly.
const jwksFailureCooldown = 5 * time.Second

// recordFetchFailure backdates the timestamps so that the next attempt waits
// jwksFailureCooldown.
func (c *JWKCache) recordFetchFailure(jwksURL string) {
	backdated := time.Now().Add(jwksFailureCooldown - jwksForceRefreshCooldown)
	c.forceMu.Lock()
	if c.lastForceRefresh == nil {
		c.lastForceRefresh = make(map[string]time.Time)
	}
	c.lastForceRefresh[jwksURL] = backdated
	if c.lastSignatureRefresh == nil {
		c.lastSignatureRefresh = make(map[string]time.Time)
	}
	c.lastSignatureRefresh[jwksURL] = backdated
	c.forceMu.Unlock()
}

// doLiveRefresh does a singleflighted live fetch with no cooldown gate. On success
// it updates the raw cache and records the cooldown; on error the cache stays.
func (c *JWKCache) doLiveRefresh(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKSet, error) {
	candidate := &jwksFetch{done: make(chan struct{})}
	if existing, loaded := c.inflightFetches.LoadOrStore(jwksURL, candidate); loaded {
		f, _ := existing.(*jwksFetch)
		select {
		case <-f.done:
			return f.jwks, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	defer func() {
		c.inflightFetches.Delete(jwksURL)
		close(candidate.done)
	}()

	jwks, err := fetchJWKS(ctx, jwksURL, httpClient)
	if err != nil {
		candidate.err = err
		c.recordFetchFailure(jwksURL)
		return nil, err
	}
	if len(jwks.Keys) == 0 {
		candidate.err = fmt.Errorf("JWKS response contains no keys")
		c.recordFetchFailure(jwksURL)
		return nil, candidate.err
	}
	_ = c.cache.SetLocal(c.trust+jwksURL, jwks, 1*time.Hour) // Safe to ignore: cache failures are non-critical
	// Record the cooldown only after success: recording it first let one transient
	// failure serve the stale key set for the whole window.
	c.forceMu.Lock()
	if c.lastForceRefresh == nil {
		c.lastForceRefresh = make(map[string]time.Time)
	}
	c.lastForceRefresh[jwksURL] = time.Now()
	c.forceMu.Unlock()
	candidate.jwks = jwks
	return jwks, nil
}

// forceJWKSRefresh refetches at most once per cooldown, else serves the cached
// set. The bool reports a live fetch.
func (c *JWKCache) forceJWKSRefresh(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKSet, bool, error) {
	c.forceMu.Lock()
	if c.lastForceRefresh == nil {
		c.lastForceRefresh = make(map[string]time.Time)
	}
	last := c.lastForceRefresh[jwksURL]
	now := time.Now()
	if now.Sub(last) < jwksForceRefreshCooldown {
		c.forceMu.Unlock()
		// Read the cache directly: GetJWKS would fetch on a miss, which the cooldown (also
		// after a failure) forbids.
		if cached, found := c.cache.GetLocal(c.trust + jwksURL); found {
			if jwks, ok := cached.(*JWKSet); ok {
				return jwks, false, nil // served cached set, not a live fetch
			}
		}
		return nil, false, fmt.Errorf("JWKS refresh for %s is on cooldown after a recent failure", jwksURL)
	}
	c.forceMu.Unlock()

	jwks, err := c.doLiveRefresh(ctx, jwksURL, httpClient)
	return jwks, true, err // performed a live fetch
}

// GetPublicKey returns the key for kid, caching the JWKS and its parsed keys for
// an hour. A kid miss forces a bounded refresh, so rotation is picked up at once.
// Parsed keys are cached locally only: a JSON round trip of *big.Int fails, and
// Yaegi marshals the unexported field, leaking the modulus into the cache.
func (c *JWKCache) GetPublicKey(ctx context.Context, jwksURL, kid string, httpClient *http.Client) (crypto.PublicKey, error) {
	parsedKey := c.trust + jwksURL + parsedKeysSuffix
	if v, found := c.cache.GetLocal(parsedKey); found {
		if pj, ok := v.(*parsedJWKS); ok {
			if k, ok := pj.keys[kid]; ok {
				return k, nil
			}
		}
	}

	jwks, fresh, err := c.forceJWKSRefresh(ctx, jwksURL, httpClient)
	if err != nil {
		return nil, err
	}

	pj := buildParsedJWKS(jwks)
	_ = c.cache.SetLocal(parsedKey, pj, 1*time.Hour) // Safe to ignore: cache failures are non-critical

	if k, ok := pj.keys[kid]; ok {
		return k, nil
	}
	// The refresh served a cached set: an IdP that lagged behind its rotation would
	// give 401 for the whole window, so fetch once more. A live fetch that lacked the
	// kid means the kid does not exist.
	if !fresh {
		// Once per cooldown window, against bogus-kid floods.
		c.forceMu.Lock()
		if c.lastUngatedPickup == nil {
			c.lastUngatedPickup = make(map[string]time.Time)
		}
		if prev, had := c.lastUngatedPickup[jwksURL]; had && time.Since(prev) < jwksForceRefreshCooldown {
			c.forceMu.Unlock()
			return nil, fmt.Errorf("no matching public key found for kid: %s", kid)
		}
		c.lastUngatedPickup[jwksURL] = time.Now()
		c.forceMu.Unlock()
		return c.getPublicKeyFresh(ctx, jwksURL, kid, httpClient)
	}
	return nil, fmt.Errorf("no matching public key found for kid: %s", kid)
}

// getPublicKeyFresh fetches live after a signature failure: an in-place rotation
// under the same kid would otherwise give 401 until the cache expires.
func (c *JWKCache) getPublicKeyFresh(ctx context.Context, jwksURL, kid string, httpClient *http.Client) (crypto.PublicKey, error) {
	// Own per-URL cooldown: the first signature failure after a rotation fetches;
	// later ones use the cache, so bad signatures cannot amplify into IdP load.
	c.forceMu.Lock()
	withinCooldown := c.lastSignatureRefresh != nil &&
		time.Since(c.lastSignatureRefresh[jwksURL]) < jwksForceRefreshCooldown
	c.forceMu.Unlock()

	if withinCooldown {
		if v, found := c.cache.GetLocal(c.trust + jwksURL + parsedKeysSuffix); found {
			if pj, ok := v.(*parsedJWKS); ok {
				if k, ok := pj.keys[kid]; ok {
					return k, nil
				}
			}
		}
		if cached, found := c.cache.GetLocal(c.trust + jwksURL); found {
			if jwks, ok := cached.(*JWKSet); ok {
				if k, ok := buildParsedJWKS(jwks).keys[kid]; ok {
					return k, nil
				}
			}
		}
		return nil, fmt.Errorf("no matching public key found for kid after forced refresh: %s", kid)
	}

	jwks, err := c.doLiveRefresh(ctx, jwksURL, httpClient)
	if err != nil {
		return nil, err
	}
	c.forceMu.Lock()
	if c.lastSignatureRefresh == nil {
		c.lastSignatureRefresh = make(map[string]time.Time)
	}
	c.lastSignatureRefresh[jwksURL] = time.Now()
	c.forceMu.Unlock()
	pj := buildParsedJWKS(jwks)
	parsedKey := c.trust + jwksURL + parsedKeysSuffix
	_ = c.cache.SetLocal(parsedKey, pj, 1*time.Hour) // Safe to ignore: cache failures are non-critical
	if k, ok := pj.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("no matching public key found for kid after forced refresh: %s", kid)
}

// buildParsedJWKS parses every key by kid, skipping bad ones.
func buildParsedJWKS(jwks *JWKSet) *parsedJWKS {
	out := make(map[string]crypto.PublicKey, len(jwks.Keys))
	for i := range jwks.Keys {
		k := &jwks.Keys[i]
		if k.Kid == "" {
			continue
		}
		// Skip keys that are not intended for signature verification.
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if len(k.KeyOps) > 0 {
			hasVerify := false
			for _, op := range k.KeyOps {
				if op == "verify" {
					hasVerify = true
					break
				}
			}
			if !hasVerify {
				continue
			}
		}
		var pub crypto.PublicKey
		var err error
		switch k.Kty {
		case "RSA":
			pub, err = k.ToRSAPublicKey()
		case "EC":
			pub, err = k.ToECDSAPublicKey()
		default:
			continue
		}
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	return &parsedJWKS{keys: out}
}

// Cleanup is a no-op as cleanup is handled by UniversalCache
func (c *JWKCache) Cleanup() {
	// Handled internally by UniversalCache
}

// Close is a no-op as the cache is managed globally
func (c *JWKCache) Close() {
	// Managed by global cache manager
}

// fetchJWKS fetches JWKS from a remote URL
func fetchJWKS(ctx context.Context, jwksURL string, httpClient *http.Client) (*JWKSet, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("error creating JWKS request: %w", err)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error fetching JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // Safe to ignore: closing body on defer

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 10*1024)) // Safe to ignore: reading error body for diagnostics
		return nil, fmt.Errorf("JWKS fetch failed with status %d: %s", resp.StatusCode, body)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, fmt.Errorf("error reading JWKS response: %w", err)
	}
	if len(body) > 1<<20 {
		return nil, fmt.Errorf("JWKS response exceeds 1 MiB limit")
	}

	var jwks JWKSet
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("error parsing JWKS: %w", err)
	}

	return &jwks, nil
}

// ToRSAPublicKey converts a JWK to an RSA public key.
// Returns an error if the JWK is not an RSA key or if the key data is invalid.
func (jwk *JWK) ToRSAPublicKey() (*rsa.PublicKey, error) {
	if jwk.Kty != "RSA" {
		return nil, fmt.Errorf("not an RSA key")
	}

	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("error decoding modulus: %w", err)
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("error decoding exponent: %w", err)
	}

	// Convert exponent bytes to int
	var e int
	if len(eBytes) <= 8 {
		// Pad to 8 bytes for uint64
		paddedE := make([]byte, 8)
		copy(paddedE[8-len(eBytes):], eBytes)
		eUint64 := binary.BigEndian.Uint64(paddedE)
		// RSA exponents are typically small (65537 is common), so overflow is not a concern
		// #nosec G115 -- RSA public exponents are small values that fit in int
		e = int(eUint64)
	} else {
		return nil, fmt.Errorf("exponent too large")
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}, nil
}

// ToECDSAPublicKey converts a JWK to an ECDSA public key.
// Returns an error if the JWK is not an EC key or if the key data is invalid.
func (jwk *JWK) ToECDSAPublicKey() (*ecdsa.PublicKey, error) {
	if jwk.Kty != "EC" {
		return nil, fmt.Errorf("not an EC key")
	}

	var curve elliptic.Curve
	switch jwk.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported curve: %s", jwk.Crv)
	}

	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, fmt.Errorf("error decoding X coordinate: %w", err)
	}

	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, fmt.Errorf("error decoding Y coordinate: %w", err)
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// GetKey finds a key by its ID (kid) in the JWKSet.
// Returns nil if no key with the given ID is found.
func (jwks *JWKSet) GetKey(kid string) *JWK {
	for i := range jwks.Keys {
		if jwks.Keys[i].Kid == kid {
			return &jwks.Keys[i]
		}
	}
	return nil
}

// jwkToPEM converts a JWK to PEM format for signature verification
func jwkToPEM(jwk *JWK) ([]byte, error) {
	var publicKey interface{}
	var err error

	switch jwk.Kty {
	case "RSA":
		publicKey, err = jwk.ToRSAPublicKey()
		if err != nil {
			return nil, fmt.Errorf("failed to convert RSA JWK: %w", err)
		}
	case "EC":
		publicKey, err = jwk.ToECDSAPublicKey()
		if err != nil {
			return nil, fmt.Errorf("failed to convert EC JWK: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported key type: %s", jwk.Kty)
	}

	// Marshal the public key to DER format
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	// Encode to PEM format
	pemBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	}

	return pem.EncodeToMemory(pemBlock), nil
}
