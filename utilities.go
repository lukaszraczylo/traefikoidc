// Package traefikoidc: helper methods of TraefikOidc.
package traefikoidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// metadataSnap returns the published snapshot or nil. It avoids metadataMu:
// under Yaegi an RLock costs milliseconds.
func (t *TraefikOidc) metadataSnap() *MetadataSnapshot {
	v := t.metadataSnapshot.Load()
	if v == nil {
		return nil
	}
	s, _ := v.(*MetadataSnapshot)
	return s
}

// metadataReady reports whether provider metadata has been adopted, read the
// same way ServeHTTP reads it: the snapshot, else issuerURL under metadataMu.
func (t *TraefikOidc) metadataReady() bool {
	if snap := t.metadataSnap(); snap != nil {
		return snap.IssuerURL != ""
	}
	t.metadataMu.RLock()
	defer t.metadataMu.RUnlock()
	return t.issuerURL != ""
}

// lifecycleCtx returns the instance context, which Close cancels, or
// context.Background for instances built without New.
func (t *TraefikOidc) lifecycleCtx() context.Context {
	if t.ctx != nil {
		return t.ctx
	}
	return context.Background()
}

// safeLogDebug provides nil-safe logging for debug messages
func (t *TraefikOidc) safeLogDebug(msg string) {
	if t.logger != nil {
		t.logger.Debug("%s", msg)
	}
}

// safeLogDebugf provides nil-safe logging for formatted debug messages
func (t *TraefikOidc) safeLogDebugf(format string, args ...interface{}) {
	if t.logger != nil {
		t.logger.Debugf(format, args...)
	}
}

// safeLogError provides nil-safe logging for error messages
func (t *TraefikOidc) safeLogError(msg string) {
	if t.logger != nil {
		t.logger.Error("%s", msg)
	}
}

// safeLogErrorf provides nil-safe logging for formatted error messages
func (t *TraefikOidc) safeLogErrorf(format string, args ...interface{}) {
	if t.logger != nil {
		t.logger.Errorf(format, args...)
	}
}

// safeLogInfo provides nil-safe logging for info messages
func (t *TraefikOidc) safeLogInfo(msg string) {
	if t.logger != nil {
		t.logger.Info("%s", msg)
	}
}

// Unicode case folding maps U+0130 and U+212A to ASCII letters, so another
// identifier would match an allow list entry.
var asciiLower = strings.NewReplacer(
	"A", "a", "B", "b", "C", "c", "D", "d", "E", "e", "F", "f", "G", "g", "H", "h", "I", "i",
	"J", "j", "K", "k", "L", "l", "M", "m", "N", "n", "O", "o", "P", "p", "Q", "q", "R", "r",
	"S", "s", "T", "t", "U", "u", "V", "v", "W", "w", "X", "x", "Y", "y", "Z", "z",
)

func lowerASCII(s string) string {
	return asciiLower.Replace(s)
}

// isAllowedUser applies allowedUsers, and allowedUserDomains only when the
// identifier claim is email.
func (t *TraefikOidc) isAllowedUser(userIdentifier string) bool {
	if len(t.allowedUserDomains) == 0 && len(t.allowedUsers) == 0 {
		return true
	}

	if len(t.allowedUsers) > 0 {
		_, userAllowed := t.allowedUsers[lowerASCII(userIdentifier)]
		if userAllowed {
			t.logger.Debugf("User identifier %s is explicitly allowed in allowedUsers", userIdentifier)
			return true
		}
	}

	if t.userIdentifierClaim == "email" && strings.Contains(userIdentifier, "@") {
		return t.isAllowedDomain(userIdentifier)
	}

	if len(t.allowedUserDomains) > 0 && t.userIdentifierClaim != "email" {
		t.logger.Debugf("AllowedUserDomains is configured but userIdentifierClaim is '%s', not 'email'. Domain validation skipped for: %s",
			t.userIdentifierClaim, userIdentifier)
	}

	if len(t.allowedUsers) > 0 {
		t.logger.Debugf("User identifier %s is not in the allowed users list", userIdentifier)
	}

	return false
}

// isAllowedBearerUser applies the allow lists to a bearer identifier. The domain
// rule trusts only "sub": a user can set other claims to any address.
func (t *TraefikOidc) isAllowedBearerUser(identifier string) bool {
	if t.bearerIdentifierClaim == "sub" || t.bearerIdentifierClaim == "" ||
		(len(t.allowedUserDomains) == 0 && len(t.allowedUsers) == 0) {
		return t.isAllowedUser(identifier)
	}
	_, ok := t.allowedUsers[lowerASCII(identifier)]
	return ok
}

// isAllowedDomain reports whether an email is allowed by domain or user list.
func (t *TraefikOidc) isAllowedDomain(email string) bool {
	if len(t.allowedUserDomains) == 0 && len(t.allowedUsers) == 0 {
		return true
	}

	if len(t.allowedUsers) > 0 {
		_, userAllowed := t.allowedUsers[lowerASCII(email)]
		if userAllowed {
			t.logger.Debugf("Email %s is explicitly allowed in allowedUsers", email)
			return true
		}
	}

	if len(t.allowedUserDomains) > 0 {
		parts := strings.Split(email, "@")
		if len(parts) != 2 {
			t.logger.Errorf("Invalid email format encountered: %s", email)
			return false
		}

		domain := lowerASCII(parts[1])
		if t.domainAllowed(domain) {
			t.logger.Debugf("Email domain %s is allowed", domain)
			return true
		} else {
			t.logger.Debugf("Email domain %s is NOT allowed. Allowed domains: %v",
				domain, keysFromMap(t.allowedUserDomains))
		}
	} else if len(t.allowedUsers) > 0 {
		t.logger.Debugf("Email %s is not in the allowed users list: %v",
			email, keysFromMap(t.allowedUsers))
	}

	return false
}

// domainAllowed matches a configured domain or any subdomain of it (leading "."
// required, so "badexample.com" does not match).
func (t *TraefikOidc) domainAllowed(domain string) bool {
	if _, ok := t.allowedUserDomains[domain]; ok {
		return true
	}
	for allowed := range t.allowedUserDomains {
		if len(domain) > len(allowed) && strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	return false
}

// claimScalarString returns a scalar claim as a string, numbers in decimal; ok is
// false for maps and slices.
func claimScalarString(raw interface{}) (s string, ok bool) {
	switch v := raw.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case float32:
		return strconv.FormatFloat(float64(v), 'f', -1, 32), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	default:
		return "", false
	}
}

// emailVerifiedTrue reads email_verified (bool or string). present is false when
// absent or unreadable.
func emailVerifiedTrue(v interface{}) (verified, present bool) {
	switch val := v.(type) {
	case bool:
		return val, true
	case string:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true", "1":
			return true, true
		case "false", "0":
			return false, true
		}
	case float64:
		return val != 0, true
	case json.Number:
		f, err := val.Float64()
		if err != nil {
			return false, false
		}
		return f != 0, true
	}
	return false, false
}

// emailIdentityPermitted rejects an email identifier that the IdP marks
// unverified, since the user may not control it. A missing claim passes.
func emailIdentityPermitted(userIdentifier string, claims map[string]interface{}) bool {
	if !strings.Contains(userIdentifier, "@") {
		return true
	}
	if verified, present := emailVerifiedTrue(claims["email_verified"]); present && !verified {
		return false
	}
	return true
}

// keysFromMap returns the keys of m, for logs.
func keysFromMap(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// sendErrorResponse writes JSON or HTML according to Accept.
func (t *TraefikOidc) sendErrorResponse(rw http.ResponseWriter, req *http.Request, message string, code int) {
	// A cached auth error would survive re-login.
	rw.Header().Set("Cache-Control", "no-store")
	acceptHeader := req.Header.Get("Accept")

	if strings.Contains(acceptHeader, "application/json") {
		t.logger.Debugf("Sending JSON error response (code %d): %s", code, message)
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(code)
		_ = json.NewEncoder(rw).Encode(map[string]interface{}{
			"error":             http.StatusText(code),
			"error_description": message,
			"status_code":       code,
		}) // Safe to ignore: error response write
		return
	}

	t.logger.Debugf("Sending HTML error response (code %d): %s", code, message)

	returnURL := "/"
	escapedMessage := html.EscapeString(message)

	htmlBody := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <title>Authentication Error</title>
    <style>
        body { font-family: sans-serif; padding: 20px; background-color: #f8f9fa; color: #343a40; }
        h1 { color: #dc3545; }
        a { color: #007bff; text-decoration: none; }
        a:hover { text-decoration: underline; }
        .container { max-width: 600px; margin: auto; background: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
    </style>
</head>
<body>
    <div class="container">
        <h1>Authentication Error</h1>
        <p>%s</p>
        <p><a href="%s">Return to application</a></p>
    </div>
</body>
</html>`, escapedMessage, returnURL)

	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(code)
	_, _ = rw.Write([]byte(htmlBody)) // Safe to ignore: error response write
}

// closeTestHook runs inside Close; nil in production. Tests use it to register an
// instance inside the teardown window.
var closeTestHook func()

// Close stops this instance's goroutines and releases its resources. Safe to call
// repeatedly.
func (t *TraefikOidc) Close() error {
	var closeErr error
	t.shutdownOnce.Do(func() {
		t.safeLogDebug("Closing TraefikOidc plugin instance")

		rm := GetResourceManager()

		// Stop decisions for process-global tasks go through stopIfLastInstance, never
		// through a count read here: an overlapping Traefik reload can register an
		// instance meanwhile.
		unregisterLiveInstance()

		if closeTestHook != nil {
			closeTestHook()
		}

		// Token cleanup is shared by all instances: only the last one stops it.
		stopIfLastInstance(func() {
			_ = rm.StopBackgroundTask("singleton-token-cleanup") // best effort, last instance only
		})
		// Instances of one provider and trust share the metadata refresh task, so only
		// the last one stops it.
		if t.providerURL != "" {
			stopIfLastInstance(func() {
				hash := sha256.Sum256([]byte(t.trustID + t.providerURL))
				taskName := "singleton-metadata-refresh-" + hex.EncodeToString(hash[:])[0:6]
				_ = rm.StopBackgroundTask(taskName) // Safe to ignore: best effort cleanup
			})
		}

		rm.RemoveReference(t.name)

		if t.cancelFunc != nil {
			t.cancelFunc()
			t.safeLogDebug("Context cancellation signaled to all goroutines")
		}

		if t.tokenCleanupStopChan != nil {
			close(t.tokenCleanupStopChan)
			t.safeLogDebug("tokenCleanupStopChan closed")
		}
		if t.metadataRefreshStopChan != nil {
			close(t.metadataRefreshStopChan)
			t.safeLogDebug("metadataRefreshStopChan closed")
		}

		if t.refreshCoordinator != nil {
			t.refreshCoordinator.Shutdown()
			t.safeLogDebug("refreshCoordinator shut down")
		}

		if t.goroutineWG != nil {
			done := make(chan struct{})
			go func() {
				t.goroutineWG.Wait()
				close(done)
			}()

			select {
			case <-done:
				t.safeLogDebug("All background goroutines stopped gracefully")
			case <-time.After(10 * time.Second):
				t.safeLogError("Timeout waiting for background goroutines to stop")
			}
		} else {
			t.safeLogDebug("No goroutineWG to wait for (likely in test)")
		}

		if t.httpClient != nil {
			if transport, ok := t.httpClient.Transport.(*http.Transport); ok && transport != nil {
				transport.CloseIdleConnections()
				t.safeLogDebug("HTTP client idle connections closed")
			}
		}

		if t.tokenHTTPClient != nil {
			if transport, ok := t.tokenHTTPClient.Transport.(*http.Transport); ok && transport != nil {
				transport.CloseIdleConnections()
				t.safeLogDebug("Token HTTP client idle connections closed")
			}
			if t.httpClient == nil || t.tokenHTTPClient.Transport != t.httpClient.Transport {
				if transport, ok := t.tokenHTTPClient.Transport.(*http.Transport); ok && transport != nil {
					transport.CloseIdleConnections()
					t.safeLogDebug("Token HTTP client transport closed (separate from main)")
				}
			}
		}

		if t.tokenBlacklist != nil {
			t.tokenBlacklist.Close()
			t.safeLogDebug("tokenBlacklist closed")
		}
		if t.metadataCache != nil {
			t.metadataCache.Close()
			t.safeLogDebug("metadataCache closed")
		}
		if t.tokenCache != nil {
			t.tokenCache.Close()
			t.safeLogDebug("tokenCache closed")
		}

		if t.jwkCache != nil {
			t.jwkCache.Close()
			t.safeLogDebug("t.jwkCache.Close() called as per original instruction.")
		}

		if t.sessionManager != nil {
			if err := t.sessionManager.Shutdown(); err != nil {
				t.safeLogErrorf("Error shutting down session manager: %v", err)
			} else {
				t.safeLogDebug("sessionManager shutdown completed")
			}
		}

		// The resilience manager has its own ErrorRecoveryManager: close both, or its
		// shared health check never stops.
		if t.errorRecoveryManager != nil {
			t.errorRecoveryManager.Close()
			t.safeLogDebug("Error recovery manager closed")
		}
		if t.tokenResilienceManager != nil {
			t.tokenResilienceManager.Close()
			t.safeLogDebug("Token resilience manager closed")
		}

		// Shared tasks stop only with the last instance; check again here, as a new
		// instance may have registered during the teardown above.
		stopped := stopIfLastInstance(func() {
			taskRegistry := GetGlobalTaskRegistry()
			taskRegistry.StopAllTasks()
		})
		if stopped {
			t.safeLogDebug("All global background tasks stopped")
		} else {
			t.safeLogDebug("Skipped stopping global background tasks: another instance registered during shutdown")
		}

		t.safeLogDebug("Memory pools managed by singleton pattern")

		if t.releaseCacheManager != nil {
			t.releaseCacheManager()
		}

		runtime.GC()
		t.safeLogDebug("Forced garbage collection after shutdown")

		t.safeLogDebug("TraefikOidc plugin instance closed successfully.")
	})
	return closeErr
}
