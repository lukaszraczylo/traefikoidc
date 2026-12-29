package traefikoidc

import (
	"bytes"
	"io"
	"log"
	"strings"
	"testing"
)

// fix26CapturingLogger captures only Errorf output, without touching os.Stderr.
func fix26CapturingLogger(buf *bytes.Buffer) *Logger {
	return &Logger{
		logError: log.New(buf, "", 0),
		logInfo:  log.New(io.Discard, "", 0),
		logDebug: log.New(io.Discard, "", 0),
	}
}

// A discovered http endpoint under an https provider is dropped. For jwks_uri, authorization and
// token, which login needs and which have no override, a distinct SECURITY line is logged too.
func TestUpdateMetadataEndpoints_HTTPTokenEndpointUnderHTTPSProviderFailsLoudly(t *testing.T) {
	var buf bytes.Buffer
	tObj := &TraefikOidc{
		logger:      fix26CapturingLogger(&buf),
		providerURL: "https://provider.example.com",
	}

	tObj.updateMetadataEndpoints(&ProviderMetadata{
		TokenURL: "http://provider.example.com/token",
	})

	if tObj.tokenURL != "" {
		t.Fatalf("an http token endpoint under an https provider must still be dropped, got %q", tObj.tokenURL)
	}

	logged := buf.String()
	if !strings.Contains(logged, "SECURITY:") {
		t.Fatalf("dropping an endpoint for the https-pin reason must log a SECURITY-tagged line, got:\n%s", logged)
	}
	if !strings.Contains(logged, "token") {
		t.Fatalf("the SECURITY line must name the dropped endpoint (token), got:\n%s", logged)
	}
	if !strings.Contains(logged, "http://provider.example.com/token") {
		t.Fatalf("the SECURITY line must name the dropped URL, got:\n%s", logged)
	}
	if !strings.Contains(logged, "no override") {
		t.Fatalf("the SECURITY line must state that this check has no override, got:\n%s", logged)
	}
}

// https endpoints log no SECURITY line.
func TestUpdateMetadataEndpoints_AllHTTPSCriticalEndpointsNoSecurityLog(t *testing.T) {
	var buf bytes.Buffer
	tObj := &TraefikOidc{
		logger:      fix26CapturingLogger(&buf),
		providerURL: "https://provider.example.com",
	}

	tObj.updateMetadataEndpoints(&ProviderMetadata{
		JWKSURL:  "https://provider.example.com/jwks",
		AuthURL:  "https://provider.example.com/auth",
		TokenURL: "https://provider.example.com/token",
	})

	if tObj.tokenURL != "https://provider.example.com/token" {
		t.Fatalf("an https token endpoint must be accepted, got %q", tObj.tokenURL)
	}
	if strings.Contains(buf.String(), "SECURITY:") {
		t.Fatalf("accepted https endpoints must not log a SECURITY line, got:\n%s", buf.String())
	}
}

// jwks_uri and authorization each log their own SECURITY line.
func TestUpdateMetadataEndpoints_HTTPJWKSAndAuthEndpointsFailLoudly(t *testing.T) {
	for _, tc := range []struct {
		field    string
		endpoint string
	}{
		{field: "jwks_uri", endpoint: "http://provider.example.com/jwks"},
		{field: "authorization", endpoint: "http://provider.example.com/auth"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			var buf bytes.Buffer
			tObj := &TraefikOidc{
				logger:      fix26CapturingLogger(&buf),
				providerURL: "https://provider.example.com",
			}
			md := &ProviderMetadata{}
			switch tc.field {
			case "jwks_uri":
				md.JWKSURL = tc.endpoint
			case "authorization":
				md.AuthURL = tc.endpoint
			}
			tObj.updateMetadataEndpoints(md)

			logged := buf.String()
			if !strings.Contains(logged, "SECURITY:") {
				t.Fatalf("%s: dropping the endpoint must log a SECURITY-tagged line, got:\n%s", tc.field, logged)
			}
			if !strings.Contains(logged, tc.field) {
				t.Fatalf("%s: the SECURITY line must name the endpoint, got:\n%s", tc.field, logged)
			}
		})
	}
}

// The registration endpoint never logs the SECURITY line: RegisterClient reads
// dcrConfig.RegistrationEndpoint outside updateMetadataEndpoints, so a dropped discovered value is
// independent of the override.
func TestUpdateMetadataEndpoints_RegistrationNeverLogsSecurityLine(t *testing.T) {
	var buf bytes.Buffer
	tObj := &TraefikOidc{
		logger:      fix26CapturingLogger(&buf),
		providerURL: "https://provider.example.com",
	}

	tObj.updateMetadataEndpoints(&ProviderMetadata{
		RegistrationURL: "http://provider.example.com/register",
	})

	logged := buf.String()
	if !strings.Contains(logged, "Ignoring discovered registration") {
		t.Fatalf("registration must still be dropped with the generic line, got:\n%s", logged)
	}
	if strings.Contains(logged, "SECURITY:") {
		t.Fatalf("registration must never log a SECURITY line, got:\n%s", logged)
	}
}

// A dropped end_session, revocation or introspection endpoint logs the SECURITY line only when its
// operator override is empty.
func TestUpdateMetadataEndpoints_NonCriticalEndpointsWithoutOverrideLogSecurityLine(t *testing.T) {
	for _, tc := range []struct {
		field    string
		endpoint string
	}{
		{field: "end_session", endpoint: "http://provider.example.com/logout"},
		{field: "revocation", endpoint: "http://provider.example.com/revoke"},
		{field: "introspection", endpoint: "http://provider.example.com/introspect"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			var buf bytes.Buffer
			// No override configured for any of the three.
			tObj := &TraefikOidc{
				logger:      fix26CapturingLogger(&buf),
				providerURL: "https://provider.example.com",
			}
			md := &ProviderMetadata{}
			switch tc.field {
			case "end_session":
				md.EndSessionURL = tc.endpoint
			case "revocation":
				md.RevokeURL = tc.endpoint
			case "introspection":
				md.IntrospectionURL = tc.endpoint
			}
			tObj.updateMetadataEndpoints(md)

			logged := buf.String()
			if !strings.Contains(logged, "Ignoring discovered "+tc.field) {
				t.Fatalf("%s: the endpoint must still be dropped with the generic line, got:\n%s", tc.field, logged)
			}
			if !strings.Contains(logged, "SECURITY:") {
				t.Fatalf("%s: dropping it with no configured override must log a SECURITY-tagged line, got:\n%s", tc.field, logged)
			}
			if !strings.Contains(logged, "no override") {
				t.Fatalf("%s: the SECURITY line must state that this check has no override, got:\n%s", tc.field, logged)
			}
		})
	}
}

// An operator override replaces an endpoint dropped for scheme downgrade, for all three endpoints
// that have one.
func TestUpdateMetadataEndpoints_ConfigOverrideReplacesDroppedEndpoint(t *testing.T) {
	for _, tc := range []struct {
		field        string
		droppedURL   string
		overrideURL  string
		buildMD      func(dropped string) *ProviderMetadata
		buildTObj    func(logger *Logger, override string) *TraefikOidc
		resultingURL func(tObj *TraefikOidc) string
	}{
		{
			field:       "end_session",
			droppedURL:  "http://provider.example.com/logout",
			overrideURL: "https://provider.example.com/logout-override",
			buildMD: func(dropped string) *ProviderMetadata {
				return &ProviderMetadata{EndSessionURL: dropped}
			},
			buildTObj: func(logger *Logger, override string) *TraefikOidc {
				return &TraefikOidc{
					logger:              logger,
					providerURL:         "https://provider.example.com",
					configEndSessionURL: override,
				}
			},
			resultingURL: func(tObj *TraefikOidc) string { return tObj.endSessionURL },
		},
		{
			field:       "revocation",
			droppedURL:  "http://provider.example.com/revoke",
			overrideURL: "https://provider.example.com/revoke-override",
			buildMD: func(dropped string) *ProviderMetadata {
				return &ProviderMetadata{RevokeURL: dropped}
			},
			buildTObj: func(logger *Logger, override string) *TraefikOidc {
				return &TraefikOidc{
					logger:              logger,
					providerURL:         "https://provider.example.com",
					configRevocationURL: override,
				}
			},
			resultingURL: func(tObj *TraefikOidc) string { return tObj.revocationURL },
		},
		{
			field:       "introspection",
			droppedURL:  "http://provider.example.com/introspect",
			overrideURL: "https://provider.example.com/introspect-override",
			buildMD: func(dropped string) *ProviderMetadata {
				return &ProviderMetadata{IntrospectionURL: dropped}
			},
			buildTObj: func(logger *Logger, override string) *TraefikOidc {
				return &TraefikOidc{
					logger:                 logger,
					providerURL:            "https://provider.example.com",
					configIntrospectionURL: override,
				}
			},
			resultingURL: func(tObj *TraefikOidc) string { return tObj.introspectionURL },
		},
	} {
		t.Run(tc.field, func(t *testing.T) {
			var buf bytes.Buffer
			tObj := tc.buildTObj(fix26CapturingLogger(&buf), tc.overrideURL)

			tObj.updateMetadataEndpoints(tc.buildMD(tc.droppedURL))

			if got := tc.resultingURL(tObj); got != tc.overrideURL {
				t.Fatalf("%s: the configured override must replace the dropped discovered endpoint, got %q, want %q", tc.field, got, tc.overrideURL)
			}
			if strings.Contains(buf.String(), "SECURITY:") {
				t.Fatalf("%s: has a config override, so no SECURITY line applies, got:\n%s", tc.field, buf.String())
			}
		})
	}
}
