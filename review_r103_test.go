package traefikoidc

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"text/template"
)

// A zero previous HeapAlloc must not yield infinite growth and a false leak alert.
func TestCheckForMemoryIssues_NoSpuriousLeakOnZeroHeap(t *testing.T) {
	var buf bytes.Buffer
	mm := &TaskMemoryMonitor{logger: NewLogger("")}
	mm.logger.logInfo = log.New(&buf, "", 0)
	mm.statsHistory = []TaskMemoryStats{
		{HeapAlloc: 0, NumGC: 0},
		{HeapAlloc: 0, NumGC: 0},
	}
	mm.checkForMemoryIssues(TaskMemoryStats{HeapAlloc: 1024, NumGC: 0})
	if got := buf.String(); strings.Contains(got, "Potential memory leak") {
		t.Fatalf("spurious memory-leak log with previous HeapAlloc=0: %q", got)
	}
}

// Only a whole-token "<no value>" is stripped from a rendered header, not one embedded in a claim
// value.
func TestHeaderTemplate_EmbeddedNoValuePreserved(t *testing.T) {
	oidc := &TraefikOidc{
		next:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		logger:         NewLogger("error"),
		groupClaimName: "groups",
		roleClaimName:  "roles",
		minimalHeaders: true,
		headerTemplates: map[string]*template.Template{
			"X-Note": mustTemplate("{{.Claims.note}}"),
			"X-Ip":   mustTemplate("{{.RemoteAddr}}"),
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rw := httptest.NewRecorder()
	p := &principal{
		Identifier: "user",
		Claims: map[string]interface{}{
			"sub":  "subject",
			"note": "branch<no value>submit", // embedded, not a whole token
		},
	}
	oidc.forwardAuthorized(rw, req, p)

	if got := req.Header.Get("X-Note"); got != "branch<no value>submit" {
		t.Fatalf("embedded '<no value>' in a claim value was corrupted; got %q", got)
	}
}
