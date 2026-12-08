package traefikoidc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const (
	// dcrIntegrityDomain separates the DCR MAC key from other uses of the session key.
	dcrIntegrityDomain = "traefikoidc/dcr-credentials/v1"
	// dcrStorageKeyHashLen is the number of hex chars of the metadata hash in the storage key.
	dcrStorageKeyHashLen = 32
)

// deriveDCRIntegrityKey returns HMAC-SHA256(sessionKey, dcrIntegrityDomain),
// or nil when no session key is available.
func deriveDCRIntegrityKey(sessionKey string) []byte {
	if sessionKey == "" {
		return nil
	}
	m := hmac.New(sha256.New, []byte(sessionKey))
	m.Write([]byte(dcrIntegrityDomain))
	return m.Sum(nil)
}

// dcrStorageKeyFor binds the provider URL to the registration request body so
// instances with different client metadata never share a record.
func dcrStorageKeyFor(providerURL string, requestBody []byte) string {
	sum := sha256.Sum256(requestBody)
	return providerURL + "#" + hex.EncodeToString(sum[:])[:dcrStorageKeyHashLen]
}

// dcrRecordMAC computes the MAC over the length-prefixed storage key and the
// canonical record JSON with the Integrity field cleared.
func dcrRecordMAC(macKey []byte, storageKey string, resp *ClientRegistrationResponse) (string, error) {
	canonical := *resp
	canonical.Integrity = ""
	body, err := json.Marshal(&canonical) // #nosec G117 -- the MAC must cover the persisted secret
	if err != nil {
		return "", fmt.Errorf("failed to marshal credentials for MAC: %w", err)
	}
	m := hmac.New(sha256.New, macKey)
	fmt.Fprintf(m, "%d:%s\n", len(storageKey), storageKey)
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// sealDCRRecord returns a copy of resp carrying its MAC for storageKey.
func sealDCRRecord(macKey []byte, storageKey string, resp *ClientRegistrationResponse) (*ClientRegistrationResponse, error) {
	mac, err := dcrRecordMAC(macKey, storageKey, resp)
	if err != nil {
		return nil, err
	}
	sealed := *resp
	sealed.Integrity = mac
	return &sealed, nil
}

// verifyDCRRecord reports whether resp carries a valid MAC for storageKey.
func verifyDCRRecord(macKey []byte, storageKey string, resp *ClientRegistrationResponse) bool {
	if resp == nil || resp.Integrity == "" {
		return false
	}
	want, err := dcrRecordMAC(macKey, storageKey, resp)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(resp.Integrity)
	if err != nil {
		return false
	}
	wantRaw, _ := hex.DecodeString(want)
	return hmac.Equal(got, wantRaw)
}
