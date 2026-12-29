package traefikoidc

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// The Traefik catalog analyzer passes .traefik.yml testData to New() raw, with no brace
// collapsing, so header templates there use plain {{ }}. New() must also not tail-call
// NewWithContext: under yaegi that conversion zeroes both results on the error path (issue #151).

// manifestTestData returns .traefik.yml testData as the analyzer parses it, without template
// preprocessing.
func manifestTestData(t *testing.T) map[string]any {
	t.Helper()

	raw, err := os.ReadFile(".traefik.yml")
	if err != nil {
		t.Fatalf("read .traefik.yml: %v", err)
	}

	var manifest struct {
		TestData map[string]any `yaml:"testData"`
	}
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse .traefik.yml: %v", err)
	}
	if len(manifest.TestData) == 0 {
		t.Fatal(".traefik.yml has no testData — the analyzer rejects manifests without it")
	}
	return manifest.TestData
}

// The manifest testData, decoded as piceus does (CreateConfig defaults, then testData), passes
// Validate() and New().
func TestIssue151_ManifestTestDataPassesAnalyzer(t *testing.T) {
	testData := manifestTestData(t)

	cfg := CreateConfig()
	buf, err := json.Marshal(testData)
	if err != nil {
		t.Fatalf("marshal testData: %v", err)
	}
	if err := json.Unmarshal(buf, cfg); err != nil {
		t.Fatalf("decode testData into Config: %v", err)
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("manifest testData must pass Validate() — the catalog analyzer feeds it to New() raw (issue #151): %v", err)
	}

	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h, err := New(context.Background(), next, cfg, "issue151-analyzer")
	if err != nil {
		t.Fatalf("New() with manifest testData must succeed (issue #151): %v", err)
	}
	if h == nil {
		t.Fatal("New() with manifest testData returned a nil handler")
	}
	if closer, ok := h.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

// On failure New() must return an untyped nil handler, not a typed-nil *TraefikOidc in the
// interface.
func TestIssue151_NewReturnsUntypedNilHandlerOnInvalidConfig(t *testing.T) {
	cfg := issue149BaseConfig()
	cfg.Headers = []TemplatedHeader{
		// An invalid template, as in issue #151.
		{Name: "X-User-Email", Value: `{{{{.Claims.email}}}}`},
	}

	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h, err := New(context.Background(), next, cfg, "issue151-nil")
	if err == nil {
		t.Fatal("New() must reject an invalid header template")
	}
	if h != nil {
		t.Fatalf("New() must return an untyped nil handler on error, got %T (typed nil leaks through the http.Handler interface and breaks the analyzer's error reporting)", h)
	}
}
