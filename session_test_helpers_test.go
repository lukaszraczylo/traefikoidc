package traefikoidc

import (
	"crypto/rand"
	"encoding/base64"
)

// incompressibleToken is random, so it stays too large for one cookie after compression and takes
// the chunked path.
func incompressibleToken(size int) string {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return base64.RawStdEncoding.EncodeToString(buf)
}
