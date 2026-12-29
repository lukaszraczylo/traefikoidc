package traefikoidc

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestConfigToMap_IncludesAllJSONFields pins FIX-40: configToMap is the
// single field/redaction list shared by MarshalJSON and MarshalYAML (R150),
// so every json-tagged Config field must appear as a configToMap key or the
// marshaled/logged config silently drops it again. Fields tagged
// `json:"-"` are intentionally excluded from marshaling and are skipped.
func TestConfigToMap_IncludesAllJSONFields(t *testing.T) {
	// Non-nil pointer fields so their conditional branches in configToMap
	// run and populate a map key, matching how a real, non-empty Config is
	// built.
	cfg := Config{
		Redis:                     &RedisConfig{},
		DynamicClientRegistration: &DynamicClientRegistrationConfig{},
		SecurityHeaders:           &SecurityHeadersConfig{},
	}
	result := cfg.configToMap()

	typ := reflect.TypeOf(Config{})
	var missing []string
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			continue
		}
		if _, ok := result[name]; !ok {
			missing = append(missing, name)
		}
	}

	if len(missing) > 0 {
		t.Fatalf("configToMap is missing json-tagged Config fields: %v", missing)
	}
}

func TestConfigMarshal_RedactsSecrets(t *testing.T) {
	redis := RedisConfig{Enabled: true, Address: "localhost:6379", Password: "redis-secret"}
	cfg := Config{
		ProviderURL:          "https://provider.example.com",
		ClientSecret:         "client-secret",
		SessionEncryptionKey: "encryption-key-secret",
		Redis:                &redis,
	}
	for format, codec := range map[string]struct {
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{
		"json": {json.Marshal, json.Unmarshal},
		"yaml": {yaml.Marshal, yaml.Unmarshal},
	} {
		decode := func(v any) map[string]any {
			data, err := codec.marshal(v)
			if err != nil {
				t.Fatalf("%s marshal: %v", format, err)
			}
			out := map[string]any{}
			if err := codec.unmarshal(data, &out); err != nil {
				t.Fatalf("%s unmarshal: %v", format, err)
			}
			return out
		}
		got := decode(cfg)
		for _, key := range []string{"clientSecret", "sessionEncryptionKey"} {
			if got[key] != REDACTED {
				t.Errorf("%s: %s = %v, want redacted", format, key, got[key])
			}
		}
		if got["providerURL"] != cfg.ProviderURL {
			t.Errorf("%s: providerURL = %v", format, got["providerURL"])
		}
		nested, _ := got["redis"].(map[string]any)
		for name, m := range map[string]map[string]any{"nested redis": nested, "redis": decode(redis)} {
			if m["password"] != REDACTED || m["address"] != redis.Address {
				t.Errorf("%s %s: got %v", format, name, m)
			}
		}
	}
}
