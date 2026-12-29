package traefikoidc

import "testing"

func TestRedisConfig_Validate(t *testing.T) {
	tests := []struct {
		name        string
		config      RedisConfig
		shouldError bool
	}{
		{
			name:        "disabled redis is valid",
			config:      RedisConfig{Enabled: false},
			shouldError: false,
		},
		{
			name:        "enabled redis without address",
			config:      RedisConfig{Enabled: true, Address: ""},
			shouldError: true,
		},
		{
			name: "valid enabled redis",
			config: RedisConfig{
				Enabled: true,
				Address: "localhost:6379",
			},
			shouldError: false,
		},
		{
			name: "invalid cache mode",
			config: RedisConfig{
				Enabled:   true,
				Address:   "localhost:6379",
				CacheMode: "invalid",
			},
			shouldError: true,
		},
		{
			name: "valid redis cache mode",
			config: RedisConfig{
				Enabled:   true,
				Address:   "localhost:6379",
				CacheMode: "redis",
			},
			shouldError: false,
		},
		{
			name: "valid hybrid cache mode",
			config: RedisConfig{
				Enabled:   true,
				Address:   "localhost:6379",
				CacheMode: "hybrid",
			},
			shouldError: false,
		},
		{
			name: "negative pool size",
			config: RedisConfig{
				Enabled:  true,
				Address:  "localhost:6379",
				PoolSize: -1,
			},
			shouldError: true,
		},
		{
			name: "negative connect timeout",
			config: RedisConfig{
				Enabled:        true,
				Address:        "localhost:6379",
				ConnectTimeout: -1,
			},
			shouldError: true,
		},
		{
			name: "negative read timeout",
			config: RedisConfig{
				Enabled:     true,
				Address:     "localhost:6379",
				ReadTimeout: -1,
			},
			shouldError: true,
		},
		{
			name: "negative write timeout",
			config: RedisConfig{
				Enabled:      true,
				Address:      "localhost:6379",
				WriteTimeout: -1,
			},
			shouldError: true,
		},
		{
			name: "negative hybrid L1 size",
			config: RedisConfig{
				Enabled:      true,
				Address:      "localhost:6379",
				CacheMode:    "hybrid",
				HybridL1Size: -1,
			},
			shouldError: true,
		},
		{
			name: "negative hybrid L1 memory",
			config: RedisConfig{
				Enabled:          true,
				Address:          "localhost:6379",
				CacheMode:        "hybrid",
				HybridL1MemoryMB: -1,
			},
			shouldError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if tt.shouldError && err == nil {
				t.Errorf("Expected error for config: %+v", tt.config)
			}
			if !tt.shouldError && err != nil {
				t.Errorf("Unexpected error for config %+v: %v", tt.config, err)
			}
		})
	}
}
