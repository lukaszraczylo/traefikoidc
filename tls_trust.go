package traefikoidc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
)

// tlsTrustID names the TLS trust of an instance. Metadata, keys and verdicts
// are only as good as the connection that fetched them, so shared caches must
// not serve them across trust settings. It is "" for verification against the
// system roots, which keeps the default cache keys.
func tlsTrustID(config *Config) (string, error) {
	if !config.InsecureSkipVerify && config.CACertPath == "" && config.CACertPEM == "" {
		return "", nil
	}
	var bundle []byte
	if config.CACertPath != "" {
		data, err := os.ReadFile(config.CACertPath)
		if err != nil {
			return "", fmt.Errorf("read caCertPath %q: %w", config.CACertPath, err)
		}
		bundle = data
	}
	sum := sha256.Sum256([]byte(strconv.FormatBool(config.InsecureSkipVerify) +
		strconv.Quote(string(bundle)) + strconv.Quote(config.CACertPEM)))
	return "tls-" + hex.EncodeToString(sum[:8]) + "|", nil
}
