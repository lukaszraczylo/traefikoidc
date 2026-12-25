package traefikoidc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
)

// deriveRefreshSealKey keys the refresh results that replicas share.
func deriveRefreshSealKey(secret string) []byte {
	return hkdfSHA256([]byte(secret), nil, []byte("traefikoidc refresh result v1"), 32)
}

func refreshResultAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealRefreshResult encrypts and authenticates resp, bound to cacheKey so that
// an entry copied to another key is rejected.
func sealRefreshResult(key []byte, cacheKey string, resp *TokenResponse) (string, error) {
	aead, err := refreshResultAEAD(key)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(resp) // #nosec G117 -- encrypted below before it leaves the process
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(cacheKey))), nil
}

func openRefreshResult(key []byte, cacheKey, sealed string) (*TokenResponse, bool) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, false
	}
	aead, err := refreshResultAEAD(key)
	if err != nil || len(raw) < aead.NonceSize() {
		return nil, false
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(cacheKey))
	if err != nil {
		return nil, false
	}
	resp := &TokenResponse{}
	if err := json.Unmarshal(plain, resp); err != nil {
		return nil, false
	}
	return resp, true
}
