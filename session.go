package traefikoidc

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/sessions"
	"github.com/lukaszraczylo/traefikoidc/internal/pool"
)

// constantTimeStringCompare compares two strings in constant time.
func constantTimeStringCompare(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// deriveCookieKeys derives a 64-byte HMAC key and a 32-byte AES-256 key from
// secret with HKDF-SHA256. securecookie encrypts only with a second (block) key;
// with one key the tokens in the cookie are readable. HKDF is written with
// hmac and sha256 because Yaegi may not export crypto/hkdf.
func deriveCookieKeys(secret string) (authKey, encKey []byte) {
	okm := hkdfSHA256([]byte(secret), nil, []byte("traefikoidc session cookie keys v1"), 96)
	return okm[:64], okm[64:96]
}

// hkdfSHA256 is HKDF (RFC 5869) with HMAC-SHA256.
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)
	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		exp := hmac.New(sha256.New, prk)
		exp.Write(t)
		exp.Write(info)
		exp.Write([]byte{i})
		t = exp.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// min returns the smaller of a and b.
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// generateSecureRandomString returns length random bytes, hex-encoded.
func generateSecureRandomString(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}
	return hex.EncodeToString(bytes), nil
}

// Suffixes appended to cookiePrefix to form cookie names.
// #nosec G101 -- These are cookie name suffixes, not hardcoded credentials
const (
	mainCookieSuffix     = "m"
	accessTokenSuffix    = "a"
	refreshTokenSuffix   = "r"
	idTokenSuffix        = "id"
	combinedCookieSuffix = "s" // Combined session cookie suffix
	defaultCookiePrefix  = "_oidc_raczylo_"
)

// maxCleanupCookies bounds the cookie names CleanupOldCookies emits deletion
// headers for per response (up to 4 Set-Cookie headers each).
const maxCleanupCookies = 32

const (
	// maxCookieSize is the raw data per chunk. securecookie roughly doubles it, which
	// stays well under the 4096-byte browser limit.
	maxCookieSize = 1400

	// maxCombinedChunks bounds the chunks of one combined session.
	maxCombinedChunks = 10

	// Decompressed size caps; larger data is refused, never truncated.
	maxCombinedPayloadSize   = 512 * 1024
	maxDecompressedTokenSize = 500 * 1024

	absoluteSessionTimeout = 24 * time.Hour

	minEncryptionKeyLength = 32
)

// combinedSessionPayload is the JSON of the combined cookie; short names save
// space.
type combinedSessionPayload struct {
	X  map[string]interface{} `json:"x,omitempty"`
	A  string                 `json:"a,omitempty"`
	R  string                 `json:"r,omitempty"`
	Ri int64                  `json:"ri,omitempty"` // refresh-token issued_at (unix), preserved so maxRefreshTokenAge survives combined round-trip
	I  string                 `json:"i,omitempty"`
	Ui string                 `json:"ui,omitempty"`
	Cs string                 `json:"cs,omitempty"`
	N  string                 `json:"n,omitempty"`
	Cv string                 `json:"cv,omitempty"`
	Ip string                 `json:"ip,omitempty"`
	Ru string                 `json:"ru,omitempty"` // redirect_uri of the initiate request, reused at callback
	Ca int64                  `json:"ca,omitempty"`
	Ea int64                  `json:"ea,omitempty"` // access-token expiry (unix); a dedicated field because JSON would turn an int64 in X into a float64
	Rc int                    `json:"rc,omitempty"`
	Au bool                   `json:"au,omitempty"`
}

// knownSessionKeys are the standard keys that are handled explicitly in the combined payload.
// All other mainSession.Values keys are stored in the X (extra) field.
var knownSessionKeys = map[string]bool{
	"access_token":    true,
	"refresh_token":   true,
	"id_token":        true,
	"user_identifier": true,
	"authenticated":   true,
	"csrf":            true,
	"nonce":           true,
	"code_verifier":   true,
	"incoming_path":   true,
	"redirect_url":    true,
	"created_at":      true,
	"redirect_count":  true,

	"access_token_expires_at": true,
}

// accessTokenExpiresAtKey holds the unix expiry of the stored access token;
// SetAccessToken drops it when the token changes.
const accessTokenExpiresAtKey = "access_token_expires_at"

// compressCombinedPayload returns the payload as base64 of gzipped JSON.
func compressCombinedPayload(payload *combinedSessionPayload) (string, error) {
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("failed to marshal combined payload: %w", err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(jsonData); err != nil {
		return "", fmt.Errorf("failed to compress combined payload: %w", err)
	}
	if err := gz.Close(); err != nil {
		return "", fmt.Errorf("failed to close gzip writer: %w", err)
	}

	compressed := base64.StdEncoding.EncodeToString(buf.Bytes())
	return compressed, nil
}

// decompressCombinedPayload reverses compressCombinedPayload. readers pools
// gzip.Readers: a new one allocates a 32 KB window, costly under Yaegi.
func decompressCombinedPayload(compressed string, readers *sync.Pool) (*combinedSessionPayload, error) {
	if compressed == "" {
		return nil, fmt.Errorf("empty compressed data")
	}

	data, err := base64.StdEncoding.DecodeString(compressed)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	gr, _ := readers.Get().(*gzip.Reader)
	if gr == nil {
		gr, err = gzip.NewReader(bytes.NewReader(data))
	} else {
		err = gr.Reset(bytes.NewReader(data))
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer readers.Put(gr)

	// One byte past the cap tells an oversized stream from a full one. Reading
	// to the end also verifies the gzip checksum.
	decompressed, err := io.ReadAll(io.LimitReader(gr, maxCombinedPayloadSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress: %w", err)
	}
	if len(decompressed) > maxCombinedPayloadSize {
		return nil, fmt.Errorf("combined payload exceeds %d bytes", maxCombinedPayloadSize)
	}

	var payload combinedSessionPayload
	if err := json.Unmarshal(decompressed, &payload); err != nil {
		return nil, fmt.Errorf("failed to unmarshal combined payload: %w", err)
	}

	return &payload, nil
}

// chunkDigest is the digest every chunk of a set carries for the whole payload.
func chunkDigest(data string) string {
	sum := sha256.Sum256([]byte(data))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// splitCombinedIntoChunks splits data into pieces of chunkSize.
func splitCombinedIntoChunks(data string, chunkSize int) []string {
	if len(data) <= chunkSize {
		return []string{data}
	}

	var chunks []string
	for i := 0; i < len(data); i += chunkSize {
		end := i + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunks = append(chunks, data[i:end])
	}
	return chunks
}

// assembleCombinedChunks joins the "d" values of the sessions in order, up to
// the first missing one.
func assembleCombinedChunks(sessions []*sessions.Session) string {
	if len(sessions) == 0 {
		return ""
	}

	var parts []string
	for i := 0; i < len(sessions); i++ {
		session := sessions[i]
		if session == nil {
			break
		}
		chunk, ok := session.Values["d"].(string) // "d" for data
		if !ok || chunk == "" {
			break
		}
		parts = append(parts, chunk)
	}
	return strings.Join(parts, "")
}

// compressToken returns the token gzipped and base64-encoded, or unchanged when
// that fails or does not shrink it. It checks the round trip.
func compressToken(token string) string {
	if token == "" {
		return token
	}

	dotCount := strings.Count(token, ".")
	if dotCount != 2 {
		return token
	}

	if len(token) > 50*1024 {
		return token
	}

	pm := pool.Get()
	b := pm.GetBuffer(4096)
	defer pm.PutBuffer(b)

	gz := gzip.NewWriter(b)

	written, err := gz.Write([]byte(token))
	if err != nil || written != len(token) {
		return token
	}

	if err := gz.Close(); err != nil {
		return token
	}

	compressedBytes := b.Bytes()
	if len(compressedBytes) == 0 {
		return token
	}

	compressed := base64.StdEncoding.EncodeToString(compressedBytes)

	if len(compressed) >= len(token) {
		return token
	}

	decompressed := decompressTokenInternal(compressed)
	if decompressed != token {
		return token
	}

	if strings.Count(decompressed, ".") != 2 {
		return token
	}

	return compressed
}

// decompressToken reverses compressToken, with a size cap against compression
// bombs. It returns the input when it cannot decompress.
func decompressToken(compressed string) string {
	return decompressTokenInternal(compressed)
}

// decompressTokenInternal is decompressToken without the wrapper, so
// compressToken can verify its own output.
func decompressTokenInternal(compressed string) string {
	if compressed == "" {
		return compressed
	}

	if len(compressed) > 100*1024 {
		return compressed
	}

	data, err := base64.StdEncoding.DecodeString(compressed)
	if err != nil {
		return compressed
	}

	if len(data) == 0 {
		return compressed
	}

	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return compressed
	}

	pm := pool.Get()
	readerBuf := pm.GetHTTPResponseBuffer()
	defer pm.PutHTTPResponseBuffer(readerBuf)

	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return compressed
	}

	defer func() {
		if closeErr := gz.Close(); closeErr != nil {
			_ = closeErr
		}
	}()

	decompressed, err := io.ReadAll(io.LimitReader(gz, maxDecompressedTokenSize+1))
	if err != nil {
		return compressed
	}

	if len(decompressed) == 0 || len(decompressed) > maxDecompressedTokenSize {
		return compressed
	}

	decompressedStr := string(decompressed)

	if decompressedStr != "" && strings.Count(decompressedStr, ".") != 2 {
		return compressed
	}

	return decompressedStr
}

// SessionManager stores OIDC sessions in chunked, compressed cookies and pools
// session objects.
type SessionManager struct {
	sessionPool    sync.Pool
	gzipReaders    sync.Pool
	ctx            context.Context
	store          sessions.Store
	logger         *Logger
	chunkManager   *ChunkManager
	memoryMonitor  *TaskMemoryMonitor
	cancel         context.CancelFunc
	cookieDomain   string
	cookiePrefix   string
	cookiePath     string
	sessionMaxAge  time.Duration
	activeSessions int64
	poolHits       int64
	poolMisses     int64
	cleanupMutex   sync.RWMutex
	shutdownOnce   sync.Once
	forceHTTPS     bool
	cleanupDone    bool
	hostOnly       bool
}

// NewSessionManager builds the cookie store. encryptionKey needs at least
// minEncryptionKeyLength bytes. An empty cookieDomain is derived per request, an
// empty cookiePrefix is defaultCookiePrefix, and sessionMaxAge 0 means 24h.
func NewSessionManager(encryptionKey string, forceHTTPS bool, cookieDomain string, cookiePrefix string, sessionMaxAge time.Duration, logger *Logger) (*SessionManager, error) {
	if len(encryptionKey) < minEncryptionKeyLength {
		return nil, fmt.Errorf("encryption key must be at least %d bytes long", minEncryptionKeyLength)
	}

	if cookiePrefix == "" {
		cookiePrefix = defaultCookiePrefix
	}

	if sessionMaxAge == 0 {
		sessionMaxAge = absoluteSessionTimeout
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Separate keys: the cookie is encrypted, not only signed (see deriveCookieKeys).
	authKey, encKey := deriveCookieKeys(encryptionKey)

	sm := &SessionManager{
		store:         sessions.NewCookieStore(authKey, encKey),
		forceHTTPS:    forceHTTPS,
		cookieDomain:  cookieDomain,
		cookiePrefix:  cookiePrefix,
		sessionMaxAge: sessionMaxAge,
		logger:        logger,
		chunkManager:  NewChunkManager(logger),
		ctx:           ctx,
		cancel:        cancel,
	}

	// Bind the codec timestamp and Max-Age to sessionMaxAge; gorilla's default is 30
	// days, during which a stolen cookie would stay valid.
	if cs, ok := sm.store.(*sessions.CookieStore); ok {
		cs.MaxAge(int(sessionMaxAge.Seconds()))
	}

	sm.memoryMonitor = GetGlobalTaskMemoryMonitor(logger)

	if err := sm.memoryMonitor.Start(30 * time.Second); err != nil {
		logger.Debugf("Failed to start memory monitoring: %v", err)
	}

	sm.sessionPool.New = func() interface{} {
		atomic.AddInt64(&sm.poolMisses, 1)
		sd := &SessionData{
			manager:            sm,
			accessTokenChunks:  make(map[int]*sessions.Session),
			refreshTokenChunks: make(map[int]*sessions.Session),
			idTokenChunks:      make(map[int]*sessions.Session),
			combinedChunks:     make(map[int]*sessions.Session),
			useCombinedStorage: true, // Use combined storage by default for new sessions
			refreshMutex:       sync.Mutex{},
			sessionMutex:       sync.RWMutex{},
			dirty:              false,
			inUse:              atomic.Bool{},
		}
		sd.Reset()
		return sd
	}

	go sm.backgroundCleanup()

	return sm, nil
}

func (sm *SessionManager) mainCookieName() string {
	return sm.cookiePrefix + mainCookieSuffix
}

func (sm *SessionManager) accessTokenCookieName() string {
	return sm.cookiePrefix + accessTokenSuffix
}

func (sm *SessionManager) refreshTokenCookieName() string {
	return sm.cookiePrefix + refreshTokenSuffix
}

func (sm *SessionManager) idTokenCookieName() string {
	return sm.cookiePrefix + idTokenSuffix
}

// Chunk cookies are named prefix + "s" + "_" + index, e.g. "_oidc_raczylo_s_0".
func (sm *SessionManager) combinedCookieName() string {
	return sm.cookiePrefix + combinedCookieSuffix
}

func (sm *SessionManager) combinedChunkCookieName(chunkIndex int) string {
	return fmt.Sprintf("%s_%d", sm.combinedCookieName(), chunkIndex)
}

// GetCookiePrefix returns the cookie prefix used for all OIDC session cookies.
func (sm *SessionManager) GetCookiePrefix() string {
	return sm.cookiePrefix
}

// Shutdown stops the cleanup goroutine, memory monitor and chunk manager.
func (sm *SessionManager) Shutdown() error {
	var shutdownErr error
	sm.shutdownOnce.Do(func() {
		if sm.logger != nil {
			sm.logger.Debug("SessionManager shutdown initiated")
		}

		if sm.cancel != nil {
			sm.cancel()
		}

		if sm.memoryMonitor != nil {
			sm.memoryMonitor.Stop()
		}

		if sm.chunkManager != nil {
			sm.chunkManager.Shutdown()
		}

		runtime.GC()

		if sm.logger != nil {
			sm.logger.Debug("SessionManager shutdown completed")
		}
	})
	return shutdownErr
}

func (sm *SessionManager) backgroundCleanup() {
	ticker := time.NewTicker(5 * time.Minute) // Cleanup every 5 minutes
	defer ticker.Stop()

	for {
		select {
		case <-sm.ctx.Done():
			if sm.logger != nil {
				sm.logger.Debug("Background cleanup routine terminated")
			}
			return
		case <-ticker.C:
			sm.performCleanupCycle()
		}
	}
}

func (sm *SessionManager) performCleanupCycle() {
	if sm.logger != nil {
		sm.logger.Debug("Starting background cleanup cycle")
	}

	startTime := time.Now()

	sm.PeriodicChunkCleanup()

	sm.cleanupSessionPool()

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if m.HeapAlloc > 50*1024*1024 { // 50MB threshold
		runtime.GC()
		if sm.logger != nil {
			sm.logger.Debug("Forced garbage collection due to high memory usage")
		}
	}

	duration := time.Since(startTime)
	if sm.logger != nil && sm.ctx != nil && sm.ctx.Err() == nil && !isTestMode() {
		sm.logger.Debugf("Cleanup cycle completed in %v", duration)
	}
}

func (sm *SessionManager) cleanupSessionPool() {
	cleaned := 0
	const maxCleanup = 20 // Limit cleanup per cycle to avoid performance impact

	for i := 0; i < maxCleanup; i++ {
		select {
		case <-sm.ctx.Done():
			return
		default:
		}

		if poolSession := sm.sessionPool.Get(); poolSession != nil {
			sessionData, ok := poolSession.(*SessionData)
			if ok && sessionData != nil && !sessionData.inUse.Load() {
				sessionData.Reset()
				cleaned++
			}
			sm.sessionPool.Put(poolSession)
		} else {
			break // Pool is empty
		}
	}

	if cleaned > 0 && sm.logger != nil && sm.ctx != nil && sm.ctx.Err() == nil && !isTestMode() {
		sm.logger.Debugf("Cleaned %d session pool objects", cleaned)
	}
}

// GetSessionStats returns statistics about session management
func (sm *SessionManager) GetSessionStats() map[string]interface{} {
	stats := make(map[string]interface{})
	stats["active_sessions"] = atomic.LoadInt64(&sm.activeSessions)
	stats["pool_hits"] = atomic.LoadInt64(&sm.poolHits)
	stats["pool_misses"] = atomic.LoadInt64(&sm.poolMisses)

	if sm.memoryMonitor != nil {
		if currentStats, err := sm.memoryMonitor.GetCurrentStats(); err == nil {
			stats["goroutines"] = currentStats.Goroutines
			stats["heap_alloc"] = currentStats.HeapAlloc
			stats["num_gc"] = currentStats.NumGC
		}
	}

	return stats
}

// PeriodicChunkCleanup expires chunk-manager sessions and drops pooled objects.
func (sm *SessionManager) PeriodicChunkCleanup() {
	if sm == nil || sm.logger == nil {
		return
	}

	// Skip the whole cycle after Shutdown and in test mode.
	if sm.ctx == nil || sm.ctx.Err() != nil || isTestMode() {
		return // Skip logging if context is canceled or in test mode
	}

	sm.logger.Debug("Starting comprehensive session cleanup cycle")

	cleanupStart := time.Now()
	var orphanedChunks, expiredSessions, cleanupErrors int

	if sm.store != nil {
		if cookieStore, ok := sm.store.(*sessions.CookieStore); ok {
			// Check context again before logging
			if sm.ctx != nil && sm.ctx.Err() == nil && !isTestMode() {
				sm.logger.Debug("Running session store cleanup")
			}
			_ = cookieStore
		}
	}

	if sm.chunkManager != nil {
		sm.chunkManager.CleanupExpiredSessions()
	}

	poolCleaned := 0
	for i := 0; i < 10; i++ {
		if poolSession := sm.sessionPool.Get(); poolSession != nil {
			sessionData, ok := poolSession.(*SessionData)
			if ok && sessionData != nil && !sessionData.inUse.Load() {
				sessionData.Reset()
				poolCleaned++
			}
			sm.sessionPool.Put(poolSession)
		}
	}

	if sm.ctx != nil && sm.ctx.Err() == nil && !isTestMode() {
		cleanupDuration := time.Since(cleanupStart)
		sm.logger.Debugf("Session cleanup completed in %v: pool_cleaned=%d, orphaned_chunks=%d, expired_sessions=%d, errors=%d",
			cleanupDuration, poolCleaned, orphanedChunks, expiredSessions, cleanupErrors)
	}
}

// ValidateSessionHealth checks a session's authentication state, token formats
// and tampering indicators.
func (sm *SessionManager) ValidateSessionHealth(sessionData *SessionData) error {
	if sessionData == nil {
		return fmt.Errorf("session data is nil")
	}

	if !sessionData.GetAuthenticated() {
		return fmt.Errorf("session is not authenticated or has expired")
	}

	accessToken := sessionData.GetAccessToken()
	refreshToken := sessionData.GetRefreshToken()
	idToken := sessionData.GetIDToken()

	if accessToken != "" {
		if err := sm.validateTokenFormat(accessToken, "access_token"); err != nil {
			return fmt.Errorf("access token validation failed: %w", err)
		}
	}

	if refreshToken != "" {
		if err := sm.validateTokenFormat(refreshToken, "refresh_token"); err != nil {
			return fmt.Errorf("refresh token validation failed: %w", err)
		}
	}

	if idToken != "" {
		if err := sm.validateTokenFormat(idToken, "id_token"); err != nil {
			return fmt.Errorf("ID token validation failed: %w", err)
		}
	}

	if err := sm.detectSessionTampering(sessionData); err != nil {
		return fmt.Errorf("session tampering detected: %w", err)
	}

	return nil
}

// validateTokenFormat rejects a token with corruption markers, a bad JWT
// structure or an excessive size.
func (sm *SessionManager) validateTokenFormat(token, tokenType string) error {
	if token == "" {
		return nil
	}

	if isCorruptionMarker(token) {
		return fmt.Errorf("%s contains corruption marker", tokenType)
	}

	if strings.Count(token, ".") == 2 {
		parts := strings.Split(token, ".")
		for i, part := range parts {
			if part == "" {
				return fmt.Errorf("%s has empty part %d in JWT format", tokenType, i)
			}
			if strings.ContainsAny(part, "+/=") && !strings.ContainsAny(part, "-_") {
				sm.logger.Debugf("Token %s part %d uses base64 instead of base64url encoding", tokenType, i)
			}
		}
	}

	return nil
}

// detectSessionTampering looks for path traversal and script payloads in session
// values.
func (sm *SessionManager) detectSessionTampering(sessionData *SessionData) error {
	if sessionData.mainSession == nil {
		return fmt.Errorf("main session is missing")
	}

	for key, value := range sessionData.mainSession.Values {
		if str, ok := value.(string); ok {
			if strings.Contains(str, "../") || strings.Contains(str, "..\\") {
				return fmt.Errorf("potential path traversal attempt in session key %v", key)
			}
			if strings.Contains(str, "<script") || strings.Contains(str, "javascript:") {
				return fmt.Errorf("potential XSS attempt in session key %v", key)
			}
			if len(str) > 10000 {
				return fmt.Errorf("suspiciously long session value for key %v (length: %d)", key, len(str))
			}
		}
	}

	return nil
}

// GetSessionMetrics returns configuration and security settings for monitoring.
func (sm *SessionManager) GetSessionMetrics() map[string]interface{} {
	metrics := make(map[string]interface{})
	metrics["session_manager_type"] = "CookieStore"
	metrics["force_https"] = sm.forceHTTPS
	metrics["absolute_timeout_hours"] = sm.sessionMaxAge.Hours()
	metrics["max_cookie_size"] = maxCookieSize
	metrics["max_encoded_cookie_size"] = maxCookieSize * 2 // ~2x encoding overhead

	if cookieStore, ok := sm.store.(*sessions.CookieStore); ok && len(cookieStore.Codecs) > 0 {
		metrics["has_encryption"] = true
		metrics["codec_count"] = len(cookieStore.Codecs)
	} else {
		metrics["has_encryption"] = false
	}

	metrics["pool_implementation"] = "sync.Pool"

	return metrics
}

// EnhanceSessionSecurity returns options (nil allowed) hardened for request r:
// HttpOnly, SameSite, Secure, Path and Domain.
func (sm *SessionManager) EnhanceSessionSecurity(options *sessions.Options, r *http.Request) *sessions.Options {
	if options == nil {
		options = &sessions.Options{}
	}

	if r != nil {
		userAgent := r.Header.Get("User-Agent")
		if userAgent == "" {
			sm.logger.Debugf("Request from %s missing User-Agent header", r.RemoteAddr)
			options.MaxAge = int((sm.sessionMaxAge / 2).Seconds())
		}

		if r.Header.Get("X-Forwarded-Proto") == "https" || r.TLS != nil || sm.forceHTTPS {
			options.Secure = true
		}

		// Always Lax: the OAuth callback is a cross-site navigation, and switching by
		// request type causes redirect loops.
		options.SameSite = http.SameSiteLaxMode
	}

	options.HttpOnly = true
	options.Path = sm.effectiveCookiePath()

	if sm.hostOnly {
		options.Secure = true
		options.Domain = ""
	} else if sm.cookieDomain != "" {
		options.Domain = sm.cookieDomain
		sm.logger.Debugf("Using configured cookie domain: %s", sm.cookieDomain)
	} else if options.Domain == "" && r != nil {
		host := r.Host
		// Strip the port first: a ported r.Host would fail the suffix check and fall back
		// to the parent X-Forwarded-Host, sharing the token cookie with sibling
		// subdomains.
		if ci := strings.Index(host, ":"); ci != -1 {
			host = host[:ci]
		}

		if forwardedHost := r.Header.Get("X-Forwarded-Host"); forwardedHost != "" {
			fh := forwardedHost
			if ci := strings.Index(fh, ":"); ci != -1 {
				fh = fh[:ci]
			}
			// X-Forwarded-Host is the external host behind the proxy. Keep it unless it is a
			// strict parent of r.Host: that would share the token cookie with sibling
			// subdomains. DNS names and cookie Domain are case-insensitive.
			host = strings.ToLower(host)
			fh = strings.ToLower(fh)
			if !strings.HasSuffix(host, "."+fh) {
				host = fh
			}
		}

		if host != "" && !strings.Contains(host, "localhost") && !strings.Contains(host, "127.0.0.1") {
			if colonIndex := strings.Index(host, ":"); colonIndex != -1 {
				host = host[:colonIndex]
			}
			options.Domain = host
			sm.logger.Debugf("Auto-detected cookie domain: %s", host)
		}
	}

	return options
}

// getSessionOptions returns the base cookie options; isSecure sets Secure.
func (sm *SessionManager) getSessionOptions(isSecure bool) *sessions.Options {
	baseOptions := &sessions.Options{
		HttpOnly: true,
		Secure:   isSecure || sm.forceHTTPS,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sm.sessionMaxAge.Seconds()),
		Path:     sm.effectiveCookiePath(),
		Domain:   sm.cookieDomain,
	}
	return baseOptions
}

// hostCookiePrefix makes a browser accept a cookie only from the exact host,
// with Secure, Path=/ and no Domain.
const hostCookiePrefix = "__Host-"

// useHostOnlyCookies switches to "__Host-" cookies. Call it before the first request.
func (sm *SessionManager) useHostOnlyCookies() {
	sm.hostOnly = true
	sm.cookiePrefix = hostCookiePrefix + strings.TrimPrefix(sm.cookiePrefix, hostCookiePrefix)
	// Some expiry paths use the store defaults, and a browser ignores a "__Host-"
	// deletion without Secure.
	if cs, ok := sm.store.(*sessions.CookieStore); ok {
		cs.Options.Secure, cs.Options.Domain, cs.Options.Path = true, "", "/"
	}
}

// hasDuplicateCookie reports whether req repeats a session cookie name.
func (sm *SessionManager) hasDuplicateCookie(req *http.Request) bool {
	seen := map[string]bool{}
	for _, c := range req.Cookies() {
		if !strings.HasPrefix(c.Name, sm.cookiePrefix) {
			continue
		}
		if seen[c.Name] {
			return true
		}
		seen[c.Name] = true
	}
	return false
}

// writableSession returns the session for a cookie that is about to be written
// or expired. gorilla returns an empty session together with a decode error, and
// that empty session overwrites the bad cookie. It is nil only for a bad name.
func (sm *SessionManager) writableSession(r *http.Request, name string) (*sessions.Session, error) {
	session, err := sm.store.Get(r, name)
	if session == nil {
		return nil, err
	}
	if err != nil {
		sm.logger.Debugf("Replacing undecodable cookie %s: %v", name, err)
	}
	return session, nil
}

// maxDuplicateDecodes bounds the decryption work a forged Cookie header can cause.
const maxDuplicateDecodes = 64

// decodes reports whether value is a cookie this manager sealed under name.
func (sm *SessionManager) decodes(name, value string) bool {
	probe := &http.Request{Header: http.Header{}}
	probe.AddCookie(&http.Cookie{Name: name, Value: value}) // #nosec G124 -- request cookie, never sent
	session, err := sm.store.New(probe, name)
	return err == nil && !session.IsNew
}

// dropShadowingCookies removes undecodable session cookies that share a name
// with a decodable one. The store reads only the first cookie of a name, and a
// cookie of another Domain or Path cannot be overwritten.
func (sm *SessionManager) dropShadowingCookies(r *http.Request) {
	var pairs []string
	for _, line := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			if pair = strings.TrimSpace(pair); pair != "" {
				pairs = append(pairs, pair)
			}
		}
	}

	count := map[string]int{}
	for _, pair := range pairs {
		name, _, _ := strings.Cut(pair, "=")
		count[name]++
	}

	valid := make([]bool, len(pairs))
	recovered := map[string]bool{}
	budget := maxDuplicateDecodes
	for i, pair := range pairs {
		name, value, _ := strings.Cut(pair, "=")
		if count[name] < 2 || !strings.HasPrefix(name, sm.cookiePrefix) || budget == 0 {
			continue
		}
		budget--
		if sm.decodes(name, strings.Trim(value, `"`)) {
			valid[i], recovered[name] = true, true
		}
	}
	if len(recovered) == 0 {
		return
	}

	kept := make([]string, 0, len(pairs))
	for i, pair := range pairs {
		name, _, _ := strings.Cut(pair, "=")
		if !recovered[name] || valid[i] {
			kept = append(kept, pair)
		}
	}
	r.Header.Set("Cookie", strings.Join(kept, "; "))
}

// removeCookies drops the cookies whose names start with prefix from req.
func removeCookies(req *http.Request, prefix string) {
	cookies := req.Cookies()
	req.Header.Del("Cookie")
	for _, c := range cookies {
		if !strings.HasPrefix(c.Name, prefix) {
			req.AddCookie(c)
		}
	}
}

// effectiveCookiePath is cookiePath, or "/". Writes and deletions must use the
// same path: a browser deletes only on a name, domain and path match.
func (sm *SessionManager) effectiveCookiePath() string {
	if sm.cookiePath == "" {
		return "/"
	}
	return sm.cookiePath
}

// CleanupOldCookies expires session cookies left under other domain variants,
// after a domain setting change.
func (sm *SessionManager) CleanupOldCookies(w http.ResponseWriter, r *http.Request) {
	cookies := r.Cookies()

	currentDomain := sm.cookieDomain
	host := r.Host
	if forwardedHost := r.Header.Get("X-Forwarded-Host"); forwardedHost != "" {
		host = forwardedHost
	}
	if colonIndex := strings.Index(host, ":"); colonIndex != -1 {
		host = host[:colonIndex]
	}

	var domainsToClean []string

	if host != "" && !strings.Contains(host, "localhost") && !strings.Contains(host, "127.0.0.1") {
		domainsToClean = append(domainsToClean,
			host,
			"."+host,
		)

		parts := strings.Split(host, ".")
		if len(parts) > 2 {
			parentDomain := strings.Join(parts[len(parts)-2:], ".")
			domainsToClean = append(domainsToClean,
				parentDomain,
				"."+parentDomain,
			)
		}
	}

	processedCookies := make(map[string]bool)
	deletedCookies := 0

	for _, cookie := range cookies {
		// Check if cookie belongs to this middleware instance using the configured prefix
		if strings.HasPrefix(cookie.Name, sm.cookiePrefix) ||
			strings.HasPrefix(cookie.Name, "access_token_chunk_") ||
			strings.HasPrefix(cookie.Name, "refresh_token_chunk_") {

			processedCookies[cookie.Name] = true

			sm.cleanupMutex.RLock()
			shouldCleanup := currentDomain != "" && !sm.cleanupDone
			sm.cleanupMutex.RUnlock()

			if shouldCleanup && deletedCookies < maxCleanupCookies {
				deletedCookies++
				for _, domain := range domainsToClean {
					if domain == currentDomain || domain == "."+currentDomain || "."+domain == currentDomain {
						continue
					}

					deleteCookie := &http.Cookie{ // #nosec G124 -- deletion cookie: HttpOnly and SameSite are set; Secure follows the request scheme so the browser accepts the deletion over HTTP
						Name:     cookie.Name,
						Value:    "",
						Path:     sm.effectiveCookiePath(),
						Domain:   domain,
						MaxAge:   -1,
						HttpOnly: true,
						Secure:   strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || r.TLS != nil || sm.forceHTTPS,
						SameSite: http.SameSiteLaxMode,
					}
					http.SetCookie(w, deleteCookie)
					sm.logger.Debugf("Attempting to clean up cookie %s with domain %s", cookie.Name, domain)
				}
			}
		}
	}

	if len(processedCookies) > 0 {
		sm.cleanupMutex.Lock()
		if !sm.cleanupDone {
			sm.cleanupDone = true
		}
		sm.cleanupMutex.Unlock()
	}
}

// newSession returns a pooled session with no cookie state, for a request whose
// session cookie is expired: GetSession keeps reading that cookie and returns nil.
// It keeps GetSession's pool and activeSessions accounting.
func (sm *SessionManager) newSession(r *http.Request) *SessionData {
	sessionData, _ := sm.sessionPool.Get().(*SessionData) // Safe to ignore: pool return is best-effort
	if sessionData == nil {
		return nil
	}
	sessionData.Reset() // clear any stale state from a previous pooled user
	sessionData.request = r
	newGeneration := sessionData.generation.Add(1)
	sessionData.sessionOwner.Store(newGeneration)
	sessionData.inUse.Store(true)
	sessionData.dirty = false
	atomic.AddInt64(&sm.poolHits, 1)
	atomic.AddInt64(&sm.activeSessions, 1)

	// newSession runs after the cookie read failed, so create the sub-sessions that
	// later Set calls and Save write through.
	if sessionData.mainSession == nil {
		sessionData.mainSession, _ = sm.store.Get(r, sm.mainCookieName())
	}
	if sessionData.accessSession == nil {
		sessionData.accessSession, _ = sm.store.Get(r, sm.accessTokenCookieName())
	}
	if sessionData.refreshSession == nil {
		sessionData.refreshSession, _ = sm.store.Get(r, sm.refreshTokenCookieName())
	}
	if sessionData.idTokenSession == nil {
		sessionData.idTokenSession, _ = sm.store.Get(r, sm.idTokenCookieName())
	}
	return sessionData
}

// GetSession loads the session from the combined cookies, else from the legacy
// cookies, and checks its age. It fails on an invalid or timed-out session. The
// caller must release the result with returnToPoolSafely.
func (sm *SessionManager) GetSession(r *http.Request) (*SessionData, error) {
	// A browser holds one "__Host-" cookie per name, so a repeat is forged.
	// Without that guarantee a rejection could loop: a login cannot delete a
	// cookie that another Domain or Path set.
	if sm.hasDuplicateCookie(r) {
		if sm.hostOnly {
			sm.logger.Info("Ignoring session cookies: a cookie name occurs more than once")
			removeCookies(r, sm.cookiePrefix)
		} else {
			sm.dropShadowingCookies(r)
		}
	}

	sessionData, _ := sm.sessionPool.Get().(*SessionData) // Safe to ignore: pool return is best-effort
	atomic.AddInt64(&sm.poolHits, 1)
	atomic.AddInt64(&sm.activeSessions, 1)

	newGeneration := sessionData.generation.Add(1)
	sessionData.sessionOwner.Store(newGeneration)
	sessionData.inUse.Store(true)
	sessionData.request = r
	sessionData.dirty = false

	handleError := func(err error, message string) (*SessionData, error) {
		if sessionData != nil {
			sessionData.sessionOwner.Store(0)
			sessionData.inUse.Store(false)
			sessionData.Reset()
			sm.sessionPool.Put(sessionData)
			atomic.AddInt64(&sm.activeSessions, -1)
		}
		return nil, fmt.Errorf("%s: %w", message, err)
	}

	// Try to load from combined cookies first (new format)
	if sm.loadFromCombinedCookies(r, sessionData) {
		sessionData.useCombinedStorage = true
		sm.logger.Debug("Loaded session from combined cookies")

		// Check session timeout
		if sessionData.getCreatedAtUnsafe() > 0 {
			if time.Since(time.Unix(sessionData.getCreatedAtUnsafe(), 0)) > sm.sessionMaxAge {
				// handleError already pools and resets the session; calling Clear() too would pool
				// it twice, so two requests would share one object.
				return handleError(fmt.Errorf("session timeout"), "session expired")
			}
		}

		return sessionData, nil
	}

	// Fall back to legacy cookies
	sessionData.useCombinedStorage = false
	sm.logger.Debug("Loading session from legacy cookies")

	var err error
	sessionData.mainSession, err = sm.store.Get(r, sm.mainCookieName())
	if err != nil {
		return handleError(err, "failed to get main session")
	}

	if createdAt, ok := sessionData.mainSession.Values["created_at"].(int64); ok {
		if time.Since(time.Unix(createdAt, 0)) > sm.sessionMaxAge {
			// handleError already pools and resets the session (see above).
			return handleError(fmt.Errorf("session timeout"), "session expired")
		}
	}

	sessionData.accessSession, err = sm.store.Get(r, sm.accessTokenCookieName())
	if err != nil {
		return handleError(err, "failed to get access token session")
	}

	sessionData.refreshSession, err = sm.store.Get(r, sm.refreshTokenCookieName())
	if err != nil {
		return handleError(err, "failed to get refresh token session")
	}

	sessionData.idTokenSession, err = sm.store.Get(r, sm.idTokenCookieName())
	if err != nil {
		return handleError(err, "failed to get ID token session")
	}

	for k := range sessionData.accessTokenChunks {
		delete(sessionData.accessTokenChunks, k)
	}
	for k := range sessionData.refreshTokenChunks {
		delete(sessionData.refreshTokenChunks, k)
	}
	for k := range sessionData.idTokenChunks {
		delete(sessionData.idTokenChunks, k)
	}

	sm.getTokenChunkSessions(r, sm.accessTokenCookieName(), sessionData.accessTokenChunks)
	sm.getTokenChunkSessions(r, sm.refreshTokenCookieName(), sessionData.refreshTokenChunks)
	sm.getTokenChunkSessions(r, sm.idTokenCookieName(), sessionData.idTokenChunks)

	// If legacy session has data, migrate to combined storage on next save
	if !sessionData.mainSession.IsNew {
		sessionData.useCombinedStorage = true
		sessionData.dirty = true // Mark dirty to trigger migration on save
		sm.logger.Debug("Legacy session found, will migrate to combined storage on save")
	}

	return sessionData, nil
}

// loadFromCombinedCookies attempts to load session data from combined cookies.
// Returns true if combined cookies were found and successfully loaded.
func (sm *SessionManager) loadFromCombinedCookies(r *http.Request, sessionData *SessionData) bool {
	// Check if first combined chunk exists
	firstChunk, err := sm.store.Get(r, sm.combinedChunkCookieName(0))
	if err != nil || firstChunk.IsNew {
		return false
	}

	totalChunks, ok := firstChunk.Values["n"].(int)
	if !ok || totalChunks < 1 || totalChunks > maxCombinedChunks {
		sm.logger.Debugf("Invalid combined cookie chunk count: %v", firstChunk.Values["n"])
		return false
	}
	// Chunk 0 must carry index 0; a mismatch means a mixed-generation set from an
	// interrupted save.
	if idx, idxOk := firstChunk.Values["i"].(int); !idxOk || idx != 0 {
		sm.logger.Debugf("Combined cookie chunk 0 has invalid index: %v", firstChunk.Values["i"])
		return false
	}

	// Every chunk of one save has the same id and payload digest. Cookies of earlier
	// releases have neither.
	saveID, _ := firstChunk.Values["g"].(string)
	digest, _ := firstChunk.Values["h"].(string)
	if (saveID == "") != (digest == "") {
		sm.logger.Debug("Combined cookie chunk 0 has an incomplete stamp")
		return false
	}

	chunkSessions := make([]*sessions.Session, totalChunks)
	chunkSessions[0] = firstChunk
	sessionData.combinedChunks[0] = firstChunk

	for i := 1; i < totalChunks; i++ {
		chunk, err := sm.store.Get(r, sm.combinedChunkCookieName(i))
		if err != nil || chunk.IsNew {
			sm.logger.Debugf("Missing combined cookie chunk %d", i)
			return false
		}
		// Check each chunk's index and count: a partial write can otherwise reassemble
		// into valid-looking but wrong data.
		idx, idxOk := chunk.Values["i"].(int)
		n, nOk := chunk.Values["n"].(int)
		if !idxOk || idx != i || !nOk || n != totalChunks {
			sm.logger.Debugf("Combined cookie chunk %d has mismatched metadata (i=%v n=%v, want i=%d n=%d)", i, chunk.Values["i"], chunk.Values["n"], i, totalChunks)
			return false
		}
		id, _ := chunk.Values["g"].(string)
		sum, _ := chunk.Values["h"].(string)
		if id != saveID || sum != digest {
			sm.logger.Debugf("Combined cookie chunk %d belongs to another save", i)
			return false
		}
		chunkSessions[i] = chunk
		sessionData.combinedChunks[i] = chunk
	}

	compressed := assembleCombinedChunks(chunkSessions)
	if compressed == "" {
		sm.logger.Debug("Failed to assemble combined chunks")
		return false
	}

	// An earlier release rewrites d, n and i but keeps g and h, so during one
	// release such a set counts as unstamped and only the gzip checksum applies.
	// The release after it can reject the mismatch.
	if digest != "" && chunkDigest(compressed) != digest {
		sm.logger.Debug("Combined cookie chunks do not match their digest, treating them as unstamped")
	}

	payload, err := decompressCombinedPayload(compressed, &sm.gzipReaders)
	if err != nil {
		sm.logger.Debugf("Failed to decompress combined payload: %v", err)
		return false
	}

	// Fill the legacy session objects too, for the getters that read them.
	sessionData.mainSession, _ = sm.store.Get(r, sm.mainCookieName())
	sessionData.accessSession, _ = sm.store.Get(r, sm.accessTokenCookieName())
	sessionData.refreshSession, _ = sm.store.Get(r, sm.refreshTokenCookieName())
	sessionData.idTokenSession, _ = sm.store.Get(r, sm.idTokenCookieName())

	sessionData.mainSession.Values["user_identifier"] = payload.Ui
	sessionData.mainSession.Values["authenticated"] = payload.Au
	sessionData.mainSession.Values["csrf"] = payload.Cs
	sessionData.mainSession.Values["nonce"] = payload.N
	sessionData.mainSession.Values["code_verifier"] = payload.Cv
	sessionData.mainSession.Values["incoming_path"] = payload.Ip
	sessionData.mainSession.Values["redirect_url"] = payload.Ru
	sessionData.mainSession.Values["created_at"] = payload.Ca
	sessionData.mainSession.Values["redirect_count"] = payload.Rc
	if payload.Ea > 0 {
		sessionData.mainSession.Values[accessTokenExpiresAtKey] = payload.Ea
	}

	for key, val := range payload.X {
		sessionData.mainSession.Values[key] = val
	}

	sessionData.accessSession.Values["token"] = payload.A
	sessionData.accessSession.Values["compressed"] = false

	sessionData.refreshSession.Values["token"] = payload.R
	sessionData.refreshSession.Values["compressed"] = false
	if payload.Ri > 0 {
		sessionData.refreshSession.Values["issued_at"] = payload.Ri
	}

	sessionData.idTokenSession.Values["token"] = payload.I
	sessionData.idTokenSession.Values["compressed"] = false

	return true
}

// getTokenChunkSessions loads the chunk cookies baseName_0, _1, ... into chunks.
func (sm *SessionManager) getTokenChunkSessions(r *http.Request, baseName string, chunks map[int]*sessions.Session) {
	// Scan up to index 50 to bound decrypts of forged cookies; one past MaxChunks
	// still trips processChunkedToken's overflow error.
	const maxChunkScan = 50
	for i := 0; i <= maxChunkScan; i++ {
		sessionName := fmt.Sprintf("%s_%d", baseName, i)
		session, err := sm.store.Get(r, sessionName)
		if err != nil || session.IsNew {
			break
		}
		chunks[i] = session
	}
}

// SessionData is one user's session, in legacy (per-token cookies) or combined
// (one compressed cookie set) storage.
type SessionData struct {
	manager *SessionManager

	request *http.Request

	// Legacy storage, kept for migration.
	mainSession *sessions.Session

	accessSession *sessions.Session

	refreshSession *sessions.Session

	idTokenSession *sessions.Session

	accessTokenChunks map[int]*sessions.Session

	refreshTokenChunks map[int]*sessions.Session

	idTokenChunks map[int]*sessions.Session

	// Combined storage.
	combinedChunks map[int]*sessions.Session

	// useCombinedStorage indicates whether to use the new combined storage format
	useCombinedStorage bool

	refreshMutex sync.Mutex

	sessionMutex sync.RWMutex

	dirty bool

	// expireCookie makes the next Save expire the cookies (Max-Age -1): set by Clear,
	// else Save would write a positive MaxAge and keep an empty session alive.
	expireCookie bool

	// inUse is an observational snapshot (refreshToken reads it). It is not the
	// ownership gate: see sessionOwner.
	inUse atomic.Bool

	// generation counts handouts of this pooled object. It never resets, so it names
	// one acquisition.
	generation atomic.Uint64

	// sessionOwner is 0 when free, else the owning generation. Release uses one
	// CompareAndSwap on it, so a stale release cannot free a newer owner's session
	// (a separate check of inUse would race).
	sessionOwner atomic.Uint64

	// idTokenMemoRaw and idTokenMemo cache the validated ID token of an unchunked,
	// uncompressed value, keyed by that value, to validate once per request. Reset
	// clears them.
	idTokenMemoRaw string
	idTokenMemo    string

	// cachedClaimsToken is the ID token whose claims are cached. Protected by
	// sessionMutex.
	cachedClaimsToken string

	cachedClaims map[string]interface{}

	// cachedClaimsErr keeps a parse failure so the request does not retry.
	cachedClaimsErr error
}

// IsDirty reports unsaved changes.
func (sd *SessionData) IsDirty() bool {
	return sd.dirty
}

// MarkDirty forces the next save, for example to re-issue the cookie.
func (sd *SessionData) MarkDirty() {
	sd.dirty = true
}

// Save writes the session cookies with options hardened for r, in combined or
// legacy form, and returns an error if any cookie fails.
func (sd *SessionData) Save(r *http.Request, w http.ResponseWriter) error {
	// Compare X-Forwarded-Proto case-insensitively, else "HTTPS" yields a cookie
	// without Secure.
	isSecure := strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || r.TLS != nil || sd.manager.forceHTTPS

	options := sd.manager.getSessionOptions(isSecure)
	options = sd.manager.EnhanceSessionSecurity(options, r)

	if sd.expireCookie {
		// Clear set this flag: the cookies written below must be expired,
		// not re-issued with a fresh positive MaxAge.
		options.MaxAge = -1
		sd.expireCookie = false
	}

	if sd.useCombinedStorage {
		return sd.saveCombined(r, w, options)
	}

	return sd.saveLegacy(r, w, options)
}

// saveCombined writes the session as one compressed, chunked cookie set.
func (sd *SessionData) saveCombined(r *http.Request, w http.ResponseWriter, options *sessions.Options) error {
	// Read all fields under one sessionMutex.RLock, so a concurrent Set cannot tear
	// the payload.
	sd.sessionMutex.RLock()
	payload := &combinedSessionPayload{
		A:  sd.getAccessTokenUnsafe(),
		R:  sd.getRefreshTokenUnsafe(),
		I:  sd.getIDTokenUnsafe(),
		Ui: sd.getUserIdentifierUnsafe(),
		Au: sd.getAuthenticatedUnsafe(),
		Cs: sd.getCSRFUnsafe(),
		N:  sd.getNonceUnsafe(),
		Cv: sd.getCodeVerifierUnsafe(),
		Ip: sd.getIncomingPathUnsafe(),
		Ru: sd.getRedirectURLUnsafe(),
		Ca: sd.getCreatedAtUnsafe(),
		Ea: sd.getAccessTokenExpiresAtUnsafe(),
		Rc: sd.getRedirectCountUnsafe(),
	}
	// issued_at lives on refreshSession, which combined storage drops; keep it so
	// maxRefreshTokenAge survives a round trip.
	if ra, ok := sd.refreshSession.Values["issued_at"].(int64); ok {
		payload.Ri = ra
	}

	if sd.mainSession != nil && len(sd.mainSession.Values) > 0 {
		extra := make(map[string]interface{})
		for key, val := range sd.mainSession.Values {
			keyStr, ok := key.(string)
			if !ok {
				continue
			}
			if knownSessionKeys[keyStr] {
				continue
			}
			extra[keyStr] = val
		}
		if len(extra) > 0 {
			payload.X = extra
		}
	}
	sd.sessionMutex.RUnlock()

	compressed, err := compressCombinedPayload(payload)
	if err != nil {
		sd.manager.logger.Errorf("Failed to compress combined payload: %v", err)
		// Fall back to legacy storage. Expire the combined chunks first: GetSession
		// reads combined first and would serve the stale payload.
		sd.expireOldCombinedChunks(r, w, options, 0)
		return sd.saveLegacy(r, w, options)
	}

	sd.manager.logger.Debugf("Combined session: raw payload compressed to %d bytes", len(compressed))

	chunks := splitCombinedIntoChunks(compressed, maxCookieSize)
	if len(chunks) > maxCombinedChunks {
		sd.manager.logger.Errorf("Combined session requires %d chunks, exceeds max %d; falling back to legacy storage", len(chunks), maxCombinedChunks)
		// Legacy storage holds up to 50 token chunks, so fall back instead of losing the
		// session. Expire the combined chunks first (see above).
		sd.expireOldCombinedChunks(r, w, options, 0)
		return sd.saveLegacy(r, w, options)
	}

	sd.manager.logger.Debugf("Combined session split into %d chunks", len(chunks))

	saveID, err := generateSecureRandomString(16)
	if err != nil {
		return fmt.Errorf("failed to create session save id: %w", err)
	}
	digest := chunkDigest(compressed)

	var firstErr error

	for i, chunkData := range chunks {
		cookieName := sd.manager.combinedChunkCookieName(i)
		session, err := sd.manager.writableSession(r, cookieName)
		if err != nil {
			sd.manager.logger.Errorf("Failed to get combined chunk session %s: %v", cookieName, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		session.Values["d"] = chunkData   // "d" for data
		session.Values["n"] = len(chunks) // "n" for total number of chunks
		session.Values["i"] = i           // "i" for index
		session.Values["g"] = saveID
		session.Values["h"] = digest
		session.Options = options

		if err := session.Save(r, w); err != nil {
			sd.manager.logger.Errorf("Failed to save combined chunk %d: %v", i, err)
			if firstErr == nil {
				firstErr = err
			}
		}
		sd.combinedChunks[i] = session
	}

	sd.expireOldCombinedChunks(r, w, options, len(chunks))

	sd.expireLegacyCookies(r, w, options)

	if firstErr == nil {
		sd.dirty = false
	}
	return firstErr
}

// saveLegacy saves in the per-token cookie layout, kept for migration.
func (sd *SessionData) saveLegacy(r *http.Request, w http.ResponseWriter, options *sessions.Options) error {
	sd.mainSession.Options = options
	sd.accessSession.Options = options
	sd.refreshSession.Options = options
	sd.idTokenSession.Options = options

	var firstErr error
	saveOrLogError := func(s *sessions.Session, name string) {
		if s == nil {
			sd.manager.logger.Errorf("Attempted to save nil session: %s", name)
			if firstErr == nil {
				firstErr = fmt.Errorf("attempted to save nil session: %s", name)
			}
			return
		}
		if err := s.Save(r, w); err != nil {
			errMsg := fmt.Errorf("failed to save %s session: %w", name, err)
			sd.manager.logger.Error("%s", errMsg.Error())
			if firstErr == nil {
				firstErr = errMsg
			}
		}
	}

	saveOrLogError(sd.mainSession, "main")
	saveOrLogError(sd.accessSession, "access token")
	saveOrLogError(sd.refreshSession, "refresh token")
	saveOrLogError(sd.idTokenSession, "ID token")

	for i, sessionChunk := range sd.accessTokenChunks {
		sessionChunk.Options = options
		saveOrLogError(sessionChunk, fmt.Sprintf("access token chunk %d", i))
	}

	for i, sessionChunk := range sd.refreshTokenChunks {
		sessionChunk.Options = options
		saveOrLogError(sessionChunk, fmt.Sprintf("refresh token chunk %d", i))
	}

	for i, sessionChunk := range sd.idTokenChunks {
		sessionChunk.Options = options
		saveOrLogError(sessionChunk, fmt.Sprintf("ID token chunk %d", i))
	}

	if firstErr == nil {
		sd.dirty = false
	}
	return firstErr
}

// expireOldCombinedChunks expires combined chunk cookies from index currentChunks on.
func (sd *SessionData) expireOldCombinedChunks(r *http.Request, w http.ResponseWriter, options *sessions.Options, currentChunks int) {
	for i := currentChunks; i < maxCombinedChunks; i++ {
		cookieName := sd.manager.combinedChunkCookieName(i)
		// Stops at an undecodable chunk, so forged cookies cannot inflate the response.
		session, err := sd.manager.store.Get(r, cookieName)
		if err != nil || session.IsNew {
			break
		}
		expireOptions := *options
		expireOptions.MaxAge = -1
		session.Options = &expireOptions
		for k := range session.Values {
			delete(session.Values, k)
		}
		if err := session.Save(r, w); err != nil {
			sd.manager.logger.Debugf("Failed to expire old combined chunk %d: %v", i, err)
		}
	}
}

// expireLegacyCookies expires legacy-layout cookies during migration.
func (sd *SessionData) expireLegacyCookies(r *http.Request, w http.ResponseWriter, options *sessions.Options) {
	expireOptions := *options
	expireOptions.MaxAge = -1

	// Do not clear the sessions sd holds: store.Get returns the same cached objects.
	expireLegacyChunk := func(cookieName string) {
		session, err := sd.manager.store.Get(r, cookieName)
		if err != nil || session.IsNew {
			return // Cookie doesn't exist
		}
		session.Options = &expireOptions
		for k := range session.Values {
			delete(session.Values, k)
		}
		_ = session.Save(r, w) // Best effort
	}

	// Expire only: sd.mainSession and friends are these same objects.
	expireLegacyMain := func(cookieName string) {
		if _, err := r.Cookie(cookieName); err != nil {
			return // Cookie doesn't exist
		}
		session, err := sd.manager.writableSession(r, cookieName)
		if err != nil {
			return
		}
		session.Options = &expireOptions
		_ = session.Save(r, w) // Best effort
	}

	expireLegacyMain(sd.manager.mainCookieName())
	expireLegacyMain(sd.manager.accessTokenCookieName())
	expireLegacyMain(sd.manager.refreshTokenCookieName())
	expireLegacyMain(sd.manager.idTokenCookieName())

	// Legacy chunk sessions are separate objects, so clearing them is safe. Walk each
	// token type on its own, so a short series does not hide the others.
	expireLegacyChunkSeries := func(baseName string) {
		for i := 0; i < 50; i++ { // Max legacy chunks was 50
			chunk := fmt.Sprintf("%s_%d", baseName, i)
			// Stops at an undecodable chunk, so forged cookies cannot inflate the response.
			session, err := sd.manager.store.Get(r, chunk)
			if err != nil || session.IsNew {
				break // No more chunks for this token type
			}
			expireLegacyChunk(chunk)
		}
	}
	expireLegacyChunkSeries(sd.manager.accessTokenCookieName())
	expireLegacyChunkSeries(sd.manager.refreshTokenCookieName())
	expireLegacyChunkSeries(sd.manager.idTokenCookieName())
}

// clearSessionValues removes all values; expire also sets MaxAge -1.
func clearSessionValues(session *sessions.Session, expire bool) {
	if session == nil {
		return
	}

	for k := range session.Values {
		delete(session.Values, k)
	}

	if expire {
		session.Options.MaxAge = -1
	}
}

// clearAllSessionData clears the main session and all token chunks.
func (sd *SessionData) clearAllSessionData(r *http.Request, expire bool) {
	clearSessionValues(sd.mainSession, expire)
	clearSessionValues(sd.accessSession, expire)
	clearSessionValues(sd.refreshSession, expire)
	clearSessionValues(sd.idTokenSession, expire)

	if expire && r != nil {
		sd.clearTokenChunks(r, sd.accessTokenChunks)
		sd.clearTokenChunks(r, sd.refreshTokenChunks)
		sd.clearTokenChunks(r, sd.idTokenChunks)
	} else {
		for k := range sd.accessTokenChunks {
			delete(sd.accessTokenChunks, k)
		}
		for k := range sd.refreshTokenChunks {
			delete(sd.refreshTokenChunks, k)
		}
		for k := range sd.idTokenChunks {
			delete(sd.idTokenChunks, k)
		}
	}

	if expire {
		sd.dirty = true
	}
}

// sessionClearReleaseHook runs after Clear returns the session to the pool, so
// tests can reacquire it before ServeHTTP's deferred return. nil outside tests.
var sessionClearReleaseHook func(*SessionData)

// Clear wipes all session data, writes expired cookies when w is non-nil, and
// always returns sd to the pool. It returns the save error.
func (sd *SessionData) Clear(r *http.Request, w http.ResponseWriter) error {
	defer func() {
		sd.returnToPoolSafely()
		if sessionClearReleaseHook != nil {
			sessionClearReleaseHook(sd)
		}
	}()

	sd.sessionMutex.Lock()
	sd.clearAllSessionData(r, true)

	// Unlock before Save, which takes the lock again.
	sd.sessionMutex.Unlock()

	var err error
	if w != nil {
		if r != nil && r.Header.Get("X-Test-Error") == "true" {
			// Return a test error without trying to save problematic data
			err = fmt.Errorf("test error triggered by X-Test-Error header")
		} else {
			sd.expireCookie = true
			err = sd.Save(r, w)
		}
	}

	sd.request = nil

	return err
}

// releaseToPool resets sd and pools it. Call it only right after winning the
// sessionOwner CompareAndSwap, so that nothing else can reach sd.
func (sd *SessionData) releaseToPool() {
	sd.inUse.Store(false)
	sd.Reset()
	sd.manager.sessionPool.Put(sd)
	atomic.AddInt64(&sd.manager.activeSessions, -1)
}

// returnToPoolSafely releases the session whoever owns it. Use it only when the
// caller is surely still the owner (no Clear and reacquire in between); else
// capture ownerGeneration at acquire time and use returnToPoolIfOwner.
func (sd *SessionData) returnToPoolSafely() {
	if sd == nil || sd.manager == nil {
		return
	}
	// Release exactly once through one CompareAndSwap, else two callers could pool
	// the same session twice and two requests would share it.
	for {
		cur := sd.sessionOwner.Load()
		if cur == 0 {
			return // already free
		}
		if sd.sessionOwner.CompareAndSwap(cur, 0) {
			break
		}
	}
	sd.releaseToPool()
}

// ownerGeneration identifies this acquisition of the pooled object; pass it to
// returnToPoolIfOwner if the call chain may Clear and reacquire sd.
func (sd *SessionData) ownerGeneration() uint64 {
	if sd == nil {
		return 0
	}
	return sd.generation.Load()
}

// returnToPoolIfOwner releases sd only if gen still owns it, so a stale deferred
// return cannot free a newer owner's session.
func (sd *SessionData) returnToPoolIfOwner(gen uint64) {
	if sd == nil || sd.manager == nil {
		return
	}
	if !sd.sessionOwner.CompareAndSwap(gen, 0) {
		return
	}
	sd.releaseToPool()
}

// clearTokenChunks clears and expires the given chunk sessions.
func (sd *SessionData) clearTokenChunks(_ *http.Request, chunks map[int]*sessions.Session) {
	for _, session := range chunks {
		clearSessionValues(session, true)
	}
}

// GetAuthenticated reports whether the session is authenticated and not expired.
func (sd *SessionData) GetAuthenticated() bool {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()

	return sd.getAuthenticatedUnsafe()
}

// getAuthenticatedUnsafe is GetAuthenticated with sessionMutex already held.
func (sd *SessionData) getAuthenticatedUnsafe() bool {
	auth, _ := sd.mainSession.Values["authenticated"].(bool)
	if !auth {
		return false
	}

	createdAt, ok := sd.mainSession.Values["created_at"].(int64)
	if !ok {
		return false
	}
	return time.Since(time.Unix(createdAt, 0)) <= sd.manager.sessionMaxAge
}

// SetAuthenticated sets the flag. true also issues a new session ID (against
// fixation) and, on the first transition, stamps created_at; it fails only if the
// ID cannot be generated.
func (sd *SessionData) SetAuthenticated(value bool) error {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	currentAuth := sd.getAuthenticatedUnsafe()
	changed := false

	if currentAuth != value {
		changed = true
	}

	if value {
		id, err := generateSecureRandomString(64)
		if err != nil {
			return fmt.Errorf("failed to generate secure session id: %w", err)
		}

		maxRetries := 5
		for retry := 0; retry < maxRetries; retry++ {
			if sd.mainSession.ID != id {
				break
			}
			id, err = generateSecureRandomString(64)
			if err != nil {
				return fmt.Errorf("failed to generate secure session id on retry %d: %w", retry, err)
			}
		}

		if sd.mainSession.ID != id {
			changed = true
		}
		sd.mainSession.ID = id
		// Stamp created_at only on the unauthenticated to authenticated transition:
		// re-asserting it on refresh would slide the absolute max age forever.
		if currentAuth != value {
			newCreationTime := time.Now().Unix()
			if oldTime, ok := sd.mainSession.Values["created_at"].(int64); !ok || oldTime != newCreationTime {
				changed = true
			}
			sd.mainSession.Values["created_at"] = newCreationTime
		}
		if oldAuth, ok := sd.mainSession.Values["authenticated"].(bool); !ok || oldAuth != value {
			changed = true
		}
	} else {
		if oldAuth, ok := sd.mainSession.Values["authenticated"].(bool); !ok || oldAuth != value {
			changed = true
		}
	}

	sd.mainSession.Values["authenticated"] = value
	if changed {
		sd.dirty = true
	}
	return nil
}

// resetSession wipes a sessions.Session before pool reuse.
func resetSession(session *sessions.Session) {
	if session == nil {
		return
	}

	clearSessionValues(session, false)

	session.ID = ""
	session.IsNew = true
}

// Reset wipes sd so nothing leaks to the next user.
func (sd *SessionData) Reset() {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	sd.clearAllSessionData(nil, false)

	resetSession(sd.mainSession)
	resetSession(sd.accessSession)
	resetSession(sd.refreshSession)
	resetSession(sd.idTokenSession)

	for k, session := range sd.combinedChunks {
		resetSession(session)
		delete(sd.combinedChunks, k)
	}

	if sd.mainSession != nil && sd.mainSession.Values != nil {
		delete(sd.mainSession.Values, "redirect_count")
	}

	sd.dirty = false
	sd.sessionOwner.Store(0)
	sd.inUse.Store(false)
	sd.request = nil
	sd.useCombinedStorage = true // Reset to use combined storage by default

	// Cached claims must not leak between users.
	sd.cachedClaimsToken = ""
	sd.cachedClaims = nil
	sd.cachedClaimsErr = nil
	sd.idTokenMemoRaw = ""
	sd.idTokenMemo = ""

	// refreshMutex needs no lock here: no request uses this session.
}

// ReturnToPool is returnToPoolSafely for cleanup paths that skip Clear.
func (sd *SessionData) ReturnToPool() {
	sd.returnToPoolSafely()
}

// GetAccessToken returns the access token (reassembled, decompressed), or "".
func (sd *SessionData) GetAccessToken() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()

	return sd.getAccessTokenUnsafe()
}

// getAccessTokenUnsafe is GetAccessToken with sessionMutex already held.
func (sd *SessionData) getAccessTokenUnsafe() string {
	token, _ := sd.accessSession.Values["token"].(string)
	compressed, _ := sd.accessSession.Values["compressed"].(bool)

	if sd.manager == nil || sd.manager.chunkManager == nil {
		// No chunk manager in tests.
		return token
	}

	result := sd.manager.chunkManager.GetToken(
		token,
		compressed,
		sd.accessTokenChunks,
		AccessTokenConfig,
	)

	if result.Error != nil {
		if token != "" && !compressed && len(sd.accessTokenChunks) == 0 {
			// Unchunked, uncompressed and not three parts: an opaque token, returned as is.
			dotCount := strings.Count(token, ".")
			if dotCount != 2 {
				if sd.manager != nil && sd.manager.logger != nil {
					sd.manager.logger.Debugf("Returning opaque access token (dots: %d) despite validation error: %v", dotCount, result.Error)
				}
				return token
			}
		}

		if sd.manager != nil && sd.manager.logger != nil {
			sd.manager.logger.Debugf("ChunkManager.GetToken error: %v", result.Error)
		}
		return ""
	}

	return result.Token
}

// SetAccessToken stores the token, compressed and chunked when large. A rejected
// token leaves the previous one in place.
func (sd *SessionData) SetAccessToken(token string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	if token != "" {
		if len(token) < 20 {
			if sd.manager != nil && sd.manager.logger != nil {
				sd.manager.logger.Debug("Token too short for opaque token (length: %d) - rejecting", len(token))
			}
			return
		}
	}

	currentAccessToken := sd.getAccessTokenUnsafe()
	if constantTimeStringCompare(currentAccessToken, token) {
		return
	}
	sd.dirty = true

	if sd.accessSession == nil {
		if sd.manager != nil && sd.manager.logger != nil {
			sd.manager.logger.Errorf("CRITICAL: accessSession is nil when trying to store token")
		}
		return
	}

	// Keep the previous token until the new one is validated: an oversized token
	// (over 100KB or 50 chunks) must not leave the session with none.

	if token == "" {
		if sd.accessSession != nil {
			sd.accessSession.Values["token"] = ""
			sd.accessSession.Values["compressed"] = false
		}
		sd.clearAccessTokenChunks()
		sd.clearAccessTokenExpiryUnsafe()
		return
	}

	compressed := compressToken(token)

	if sd.manager != nil && sd.manager.logger != nil {
		sd.manager.logger.Debugf("Token compression: original %d bytes, compressed %d bytes", len(token), len(compressed))
	}

	if len(compressed) > 100*1024 {
		if sd.manager != nil && sd.manager.logger != nil {
			sd.manager.logger.Info("Access token too large after compression (%d bytes) - storing uncompressed", len(compressed))
		}
		return
	}

	if compressed != token {
		testDecompressed := decompressToken(compressed)
		if testDecompressed != token {
			if sd.manager != nil && sd.manager.logger != nil {
				sd.manager.logger.Debug("Access token compression verification failed - storing uncompressed")
			}
			compressed = token
		}
	}

	if len(compressed) <= maxCookieSize {
		sd.clearAccessTokenChunks()
		sd.clearAccessTokenExpiryUnsafe()
		if sd.accessSession != nil {
			sd.accessSession.Values["token"] = compressed
			sd.accessSession.Values["compressed"] = (compressed != token)
			if sd.manager != nil && sd.manager.logger != nil {
				sd.manager.logger.Debugf("Stored token in session: compressed=%v, token_len=%d",
					compressed != token, len(compressed))
			}
		}
	} else {
		// Do not clear the existing token before the new chunks are validated.

		chunks := splitIntoChunks(compressed, maxCookieSize)

		if len(chunks) == 0 {
			sd.manager.logger.Error("Failed to create chunks for access token")
			return
		}

		if len(chunks) > 50 {
			sd.manager.logger.Info("Too many chunks (%d) for access token", len(chunks))
			return
		}

		testReassembled := strings.Join(chunks, "")
		// One digest on every chunk catches a mix of authentic chunk sets at assembly
		// (see processChunkedToken).
		chunkIntegrity := fmt.Sprintf("%x", sha256.Sum256([]byte(testReassembled)))
		if testReassembled != compressed {
			sd.manager.logger.Debug("Access token chunk reassembly test failed")
			return
		}

		// Chunk cookies bind to the request; without one the store cannot
		// complete, so keep the previous token.
		if sd.request == nil {
			sd.manager.logger.Error("SetAccessToken: sd.request is nil, cannot create chunk sessions")
			return
		}

		// Validated: now replace the old token.
		sd.clearAccessTokenChunks()
		sd.clearAccessTokenExpiryUnsafe()
		if sd.accessSession != nil {
			sd.accessSession.Values["token"] = ""
			sd.accessSession.Values["compressed"] = (compressed != token)
		}

		for i, chunkData := range chunks {
			sessionName := fmt.Sprintf("%s_%d", sd.manager.accessTokenCookieName(), i)

			if sd.request == nil {
				sd.manager.logger.Error("SetAccessToken: sd.request is nil, cannot create chunk session %s", sessionName)
				return
			}

			if chunkData == "" {
				sd.manager.logger.Debug("Empty chunk data at index %d", i)
				return
			}

			if len(chunkData) > maxCookieSize {
				sd.manager.logger.Info("Chunk %d size %d exceeds maxCookieSize %d", i, len(chunkData), maxCookieSize)
				return
			}

			if !validateChunkSize(chunkData) {
				sd.manager.logger.Errorf("CRITICAL: Chunk %d will exceed browser cookie limits after encoding (raw size: %d)", i, len(chunkData))
				return
			}

			session, err := sd.manager.writableSession(sd.request, sessionName)
			if err != nil {
				sd.manager.logger.Errorf("CRITICAL: Failed to get chunk session %s: %v", sessionName, err)
				return
			}

			session.Values["token_chunk"] = chunkData
			session.Values["compressed"] = (compressed != token)
			session.Values["chunk_created_at"] = time.Now().Unix()
			session.Values["token_total"] = len(chunks)
			session.Values["chunk_integrity"] = chunkIntegrity
			sd.accessTokenChunks[i] = session
		}

		sd.manager.logger.Debugf("SUCCESS: Stored access token in %d chunks", len(chunks))
	}
}

// clearAccessTokenChunks expires and drops the access token chunks. Call it only
// once committed to replacing the token. sessionMutex must be held.
func (sd *SessionData) clearAccessTokenChunks() {
	if sd.request != nil {
		sd.expireAccessTokenChunksEnhanced(nil)
	}
	for k := range sd.accessTokenChunks {
		delete(sd.accessTokenChunks, k)
	}
}

// GetRefreshToken returns the refresh token (reassembled, decompressed), or "".
func (sd *SessionData) GetRefreshToken() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()

	token, _ := sd.refreshSession.Values["token"].(string)
	compressed, _ := sd.refreshSession.Values["compressed"].(bool)

	result := sd.manager.chunkManager.GetToken(
		token,
		compressed,
		sd.refreshTokenChunks,
		RefreshTokenConfig,
	)

	if result.Error != nil {
		if token != "" && !compressed && len(sd.refreshTokenChunks) == 0 {
			// Unchunked, uncompressed and not three parts: an opaque token, returned as is.
			dotCount := strings.Count(token, ".")
			if dotCount != 2 {
				if sd.manager != nil && sd.manager.logger != nil {
					sd.manager.logger.Debugf("Returning opaque refresh token (dots: %d) despite validation error: %v", dotCount, result.Error)
				}
				return token
			}
		}
		if sd.manager != nil && sd.manager.logger != nil {
			sd.manager.logger.Debugf("ChunkManager.GetToken error for refresh token: %v", result.Error)
		}
		return ""
	}

	return result.Token
}

// SetRefreshToken stores the token, compressed and chunked when large. A rejected
// token leaves the previous one in place.
func (sd *SessionData) SetRefreshToken(token string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	if len(token) > 50*1024 {
		sd.manager.logger.Errorf("CRITICAL: Refresh token too large (%d bytes) - possible corruption, rejecting", len(token))
		return
	}

	// Read the current token without the getter: the lock is already held.
	var currentRefreshToken string
	sessionToken, _ := sd.refreshSession.Values["token"].(string)
	if sessionToken != "" {
		compressed, _ := sd.refreshSession.Values["compressed"].(bool)
		if compressed {
			decompressed := decompressToken(sessionToken)
			currentRefreshToken = decompressed
		} else {
			currentRefreshToken = sessionToken
		}
	} else if len(sd.refreshTokenChunks) > 0 {
		var chunks []string
		for i := 0; i < len(sd.refreshTokenChunks); i++ {
			if session, ok := sd.refreshTokenChunks[i]; ok {
				if chunk, chunkOk := session.Values["token_chunk"].(string); chunkOk && chunk != "" {
					chunks = append(chunks, chunk)
				}
			}
		}
		if len(chunks) == len(sd.refreshTokenChunks) {
			reassembled := strings.Join(chunks, "")
			compressed, _ := sd.refreshSession.Values["compressed"].(bool)
			if compressed {
				currentRefreshToken = decompressToken(reassembled)
			} else {
				currentRefreshToken = reassembled
			}
		}
	}
	if constantTimeStringCompare(currentRefreshToken, token) {
		return
	}
	sd.dirty = true

	if token == "" {
		if sd.request != nil {
			sd.expireRefreshTokenChunksEnhanced(nil)
		}
		for k := range sd.refreshTokenChunks {
			delete(sd.refreshTokenChunks, k)
		}
		sd.refreshSession.Values["token"] = ""
		sd.refreshSession.Values["compressed"] = false
		return
	}

	compressed := compressToken(token)

	if compressed != token {
		testDecompressed := decompressToken(compressed)
		if testDecompressed != token {
			sd.manager.logger.Errorf("CRITICAL: Refresh token compression verification failed - storing uncompressed")
			compressed = token
		}
	}

	if len(compressed) <= maxCookieSize {
		// Single-cookie layout: nothing to validate, safe to swap.
		if sd.request != nil {
			sd.expireRefreshTokenChunksEnhanced(nil)
		}
		for k := range sd.refreshTokenChunks {
			delete(sd.refreshTokenChunks, k)
		}
		sd.refreshSession.Values["token"] = compressed
		sd.refreshSession.Values["compressed"] = (compressed != token)
		sd.refreshSession.Values["issued_at"] = time.Now().Unix()
		return
	}

	// Validate every new chunk before touching session state, so an abort keeps the
	// previous token.
	chunks := splitIntoChunks(compressed, maxCookieSize)

	if len(chunks) == 0 {
		sd.manager.logger.Errorf("CRITICAL: Failed to create chunks for refresh token")
		return
	}

	if len(chunks) > 50 {
		sd.manager.logger.Errorf("CRITICAL: Too many chunks (%d) for refresh token - possible corruption", len(chunks))
		return
	}

	if sd.request == nil {
		sd.manager.logger.Errorf("CRITICAL: SetRefreshToken: sd.request is nil, cannot create chunk sessions")
		return
	}

	testReassembled := strings.Join(chunks, "")
	// One digest on every chunk catches a mix of authentic chunk sets at assembly
	// (see processChunkedToken).
	chunkIntegrity := fmt.Sprintf("%x", sha256.Sum256([]byte(testReassembled)))
	if testReassembled != compressed {
		sd.manager.logger.Errorf("CRITICAL: Refresh token chunk reassembly test failed")
		return
	}

	for i, chunkData := range chunks {
		if chunkData == "" {
			sd.manager.logger.Errorf("CRITICAL: Empty refresh token chunk data at index %d", i)
			return
		}
		if len(chunkData) > maxCookieSize {
			sd.manager.logger.Errorf("CRITICAL: Refresh token chunk %d size %d exceeds maxCookieSize %d", i, len(chunkData), maxCookieSize)
			return
		}
		if !validateChunkSize(chunkData) {
			sd.manager.logger.Errorf("CRITICAL: Refresh token chunk %d will exceed browser cookie limits after encoding (raw size: %d)", i, len(chunkData))
			return
		}
	}

	// Expire the old chunks before filling the new ones: store.Get returns the same
	// cached object per name, so expiring afterwards would wipe the new values.
	sd.expireRefreshTokenChunksEnhanced(nil)
	for k := range sd.refreshTokenChunks {
		delete(sd.refreshTokenChunks, k)
	}
	sd.refreshSession.Values["token"] = ""
	sd.refreshSession.Values["compressed"] = (compressed != token)
	sd.refreshSession.Values["issued_at"] = time.Now().Unix()

	for i, chunkData := range chunks {
		sessionName := fmt.Sprintf("%s_%d", sd.manager.refreshTokenCookieName(), i)

		session, err := sd.manager.writableSession(sd.request, sessionName)
		if err != nil {
			sd.manager.logger.Errorf("CRITICAL: Failed to get refresh token chunk session %s: %v", sessionName, err)
			return
		}

		session.Values["token_chunk"] = chunkData
		session.Values["compressed"] = (compressed != token)
		session.Values["chunk_created_at"] = time.Now().Unix()
		session.Values["token_total"] = len(chunks)
		session.Values["chunk_integrity"] = chunkIntegrity
		sd.refreshTokenChunks[i] = session
	}

	sd.manager.logger.Debugf("SUCCESS: Stored refresh token in %d chunks", len(chunks))
}

// GetRefreshTokenIssuedAt returns when the refresh token was stored, or zero.
func (sd *SessionData) GetRefreshTokenIssuedAt() time.Time {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()

	if issuedAtUnix, ok := sd.refreshSession.Values["issued_at"].(int64); ok {
		return time.Unix(issuedAtUnix, 0)
	}

	if len(sd.refreshTokenChunks) > 0 {
		if session, exists := sd.refreshTokenChunks[0]; exists {
			if chunkCreatedAt, ok := session.Values["chunk_created_at"].(int64); ok {
				return time.Unix(chunkCreatedAt, 0)
			}
		}
	}

	return time.Time{}
}

// expireAccessTokenChunksEnhanced expires every access token chunk cookie,
// orphans included; a non-nil w receives the Set-Cookie headers.
func (sd *SessionData) expireAccessTokenChunksEnhanced(w http.ResponseWriter) {
	const maxChunkSearchLimit = 50
	orphanedChunks := 0

	for i := 0; i < maxChunkSearchLimit; i++ {
		sessionName := fmt.Sprintf("%s_%d", sd.manager.accessTokenCookieName(), i)
		session, err := sd.manager.store.Get(sd.request, sessionName)
		if err != nil {
			break
		}
		if session.IsNew {
			break
		}

		if chunk, exists := session.Values["token_chunk"]; exists {
			if createdAt, ok := session.Values["chunk_created_at"].(int64); ok {
				chunkAge := time.Since(time.Unix(createdAt, 0))
				if chunkAge > 24*time.Hour {
					orphanedChunks++
					sd.manager.logger.Debugf("Found orphaned access token chunk %d (age: %v)", i, chunkAge)
				}
			} else if chunk != nil {
				orphanedChunks++
				sd.manager.logger.Debugf("Found access token chunk %d without timestamp, treating as orphaned", i)
			}
		}

		session.Options.MaxAge = -1
		session.Values = make(map[interface{}]interface{})
		if w != nil {
			if err := session.Save(sd.request, w); err != nil {
				sd.manager.logger.Errorf("failed to save expired access token chunk %d: %v", i, err)
			}
		}
	}

	if orphanedChunks > 0 {
		sd.manager.logger.Infof("Cleaned up %d orphaned access token chunks", orphanedChunks)
	}
}

// expireRefreshTokenChunksEnhanced is expireAccessTokenChunksEnhanced for the
// refresh token.
func (sd *SessionData) expireRefreshTokenChunksEnhanced(w http.ResponseWriter) {
	const maxChunkSearchLimit = 50
	orphanedChunks := 0

	for i := 0; i < maxChunkSearchLimit; i++ {
		sessionName := fmt.Sprintf("%s_%d", sd.manager.refreshTokenCookieName(), i)
		session, err := sd.manager.store.Get(sd.request, sessionName)
		if err != nil {
			break
		}
		if session.IsNew {
			break
		}

		if chunk, exists := session.Values["token_chunk"]; exists {
			if createdAt, ok := session.Values["chunk_created_at"].(int64); ok {
				chunkAge := time.Since(time.Unix(createdAt, 0))
				if chunkAge > 24*time.Hour {
					orphanedChunks++
					sd.manager.logger.Debugf("Found orphaned refresh token chunk %d (age: %v)", i, chunkAge)
				}
			} else if chunk != nil {
				orphanedChunks++
				sd.manager.logger.Debugf("Found refresh token chunk %d without timestamp, treating as orphaned", i)
			}
		}

		session.Options.MaxAge = -1
		session.Values = make(map[interface{}]interface{})
		if w != nil {
			if err := session.Save(sd.request, w); err != nil {
				sd.manager.logger.Errorf("failed to save expired refresh token chunk %d: %v", i, err)
			}
		}
	}

	if orphanedChunks > 0 {
		sd.manager.logger.Infof("Cleaned up %d orphaned refresh token chunks", orphanedChunks)
	}
}

// expireIDTokenChunksEnhanced is expireAccessTokenChunksEnhanced for the ID token.
func (sd *SessionData) expireIDTokenChunksEnhanced(w http.ResponseWriter) {
	const maxChunkSearchLimit = 50
	orphanedChunks := 0

	for i := 0; i < maxChunkSearchLimit; i++ {
		sessionName := fmt.Sprintf("%s_%d", sd.manager.idTokenCookieName(), i)
		session, err := sd.manager.store.Get(sd.request, sessionName)
		if err != nil {
			break
		}
		if session.IsNew {
			break
		}

		if chunk, exists := session.Values["token_chunk"]; exists {
			if createdAt, ok := session.Values["chunk_created_at"].(int64); ok {
				chunkAge := time.Since(time.Unix(createdAt, 0))
				if chunkAge > 24*time.Hour {
					orphanedChunks++
					sd.manager.logger.Debugf("Found orphaned ID token chunk %d (age: %v)", i, chunkAge)
				}
			} else if chunk != nil {
				orphanedChunks++
				sd.manager.logger.Debugf("Found ID token chunk %d without timestamp, treating as orphaned", i)
			}
		}

		session.Options.MaxAge = -1
		session.Values = make(map[interface{}]interface{})
		if w != nil {
			if err := session.Save(sd.request, w); err != nil {
				sd.manager.logger.Errorf("failed to save expired ID token chunk %d: %v", i, err)
			}
		}
	}

	if orphanedChunks > 0 {
		sd.manager.logger.Infof("Cleaned up %d orphaned ID token chunks", orphanedChunks)
	}
}

// splitIntoChunks splits s into pieces of at most chunkSize, capped at
// maxCookieSize.
func splitIntoChunks(s string, chunkSize int) []string {
	effectiveChunkSize := min(chunkSize, maxCookieSize)

	var chunks []string
	for len(s) > 0 {
		if len(s) > effectiveChunkSize {
			chunks = append(chunks, s[:effectiveChunkSize])
			s = s[effectiveChunkSize:]
		} else {
			chunks = append(chunks, s)
			break
		}
	}
	return chunks
}

// validateChunkSize reports whether a chunk, with an estimated 50% encoding
// overhead, stays within 2*maxCookieSize.
func validateChunkSize(chunkData string) bool {
	estimatedEncodedSize := len(chunkData) + (len(chunkData) * 50 / 100)
	return estimatedEncodedSize <= maxCookieSize*2
}

// isCorruptionMarker reports known corruption markers or invalid characters.
func isCorruptionMarker(data string) bool {
	if data == "" {
		return false
	}

	corruptionMarkers := []string{
		"__CORRUPTION_MARKER_TEST__",
		"__INVALID_BASE64_DATA__",
		"__CORRUPTED_CHUNK_DATA__",
		"!@#$%^&*()",
		"<<<CORRUPTED>>>",
	}

	for _, marker := range corruptionMarkers {
		if data == marker {
			return true
		}
	}

	if len(data) > 10 {
		invalidChars := "!@#$%^&*(){}[]|\\:;\"'<>?,`~"
		for _, char := range invalidChars {
			if strings.ContainsRune(data, char) {
				return true
			}
		}
	}

	return false
}

// GetCSRF returns the CSRF token that the state parameter must match.
func (sd *SessionData) GetCSRF() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	csrf, _ := sd.mainSession.Values["csrf"].(string)
	return csrf
}

// SetCSRF stores the CSRF token.
func (sd *SessionData) SetCSRF(token string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	currentVal, _ := sd.mainSession.Values["csrf"].(string)
	if currentVal != token {
		sd.mainSession.Values["csrf"] = token
		sd.dirty = true
	}
}

// GetNonce returns the nonce the ID token must carry.
func (sd *SessionData) GetNonce() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	nonce, _ := sd.mainSession.Values["nonce"].(string)
	return nonce
}

// SetNonce stores the nonce.
func (sd *SessionData) SetNonce(nonce string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	currentVal, _ := sd.mainSession.Values["nonce"].(string)
	if currentVal != nonce {
		sd.mainSession.Values["nonce"] = nonce
		sd.dirty = true
	}
}

// GetCodeVerifier returns the PKCE code verifier, or "".
func (sd *SessionData) GetCodeVerifier() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	codeVerifier, _ := sd.mainSession.Values["code_verifier"].(string)
	return codeVerifier
}

// SetCodeVerifier stores the PKCE code verifier.
func (sd *SessionData) SetCodeVerifier(codeVerifier string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	currentVal, _ := sd.mainSession.Values["code_verifier"].(string)
	if currentVal != codeVerifier {
		sd.mainSession.Values["code_verifier"] = codeVerifier
		sd.dirty = true
	}
}

// GetUserIdentifier returns the userIdentifierClaim value used for
// authorization and headers.
func (sd *SessionData) GetUserIdentifier() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()

	userIdentifier, _ := sd.mainSession.Values["user_identifier"].(string)
	return userIdentifier
}

// SetUserIdentifier stores the user identifier.
func (sd *SessionData) SetUserIdentifier(userIdentifier string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	currentVal, _ := sd.mainSession.Values["user_identifier"].(string)
	if currentVal != userIdentifier {
		sd.mainSession.Values["user_identifier"] = userIdentifier
		sd.dirty = true
	}
}

// GetIncomingPath returns the request URI that started authentication.
func (sd *SessionData) GetIncomingPath() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	path, _ := sd.mainSession.Values["incoming_path"].(string)
	return path
}

// maxIncomingPathLen bounds the post-login redirect path kept in the session.
const maxIncomingPathLen = 2048

// SetIncomingPath stores the URI to return to after login.
func (sd *SessionData) SetIncomingPath(path string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	// The path travels in every cookie; an oversized one would bloat the header or
	// fail the save, so drop it.
	if len(path) > maxIncomingPathLen {
		path = ""
	}
	currentVal, _ := sd.mainSession.Values["incoming_path"].(string)
	if currentVal != path {
		sd.mainSession.Values["incoming_path"] = path
		sd.dirty = true
	}
}

// GetRedirectURL returns the redirect_uri stored at initiate time; the callback
// uses it so an X-Forwarded-Host change cannot alter it.
func (sd *SessionData) GetRedirectURL() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	ru, _ := sd.mainSession.Values["redirect_url"].(string)
	return ru
}

// SetRedirectURL stores the redirect_uri used at initiate time.
func (sd *SessionData) SetRedirectURL(redirectURL string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	currentVal, _ := sd.mainSession.Values["redirect_url"].(string)
	if currentVal != redirectURL {
		sd.mainSession.Values["redirect_url"] = redirectURL
		sd.dirty = true
	}
}

func (sd *SessionData) getRedirectURLUnsafe() string {
	ru, _ := sd.mainSession.Values["redirect_url"].(string)
	return ru
}

// GetIDToken returns the ID token (reassembled, decompressed), or "".
func (sd *SessionData) GetIDToken() string {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()

	return sd.getIDTokenUnsafe()
}

// GetIDTokenClaims returns the claims of the ID token, parsed once per token with
// parser and cached until Reset. Without an ID token it returns an empty map and
// nil.
func (sd *SessionData) GetIDTokenClaims(parser func(string) (map[string]interface{}, error)) (map[string]interface{}, error) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	token := sd.getIDTokenUnsafe()
	if token == "" {
		sd.cachedClaimsToken = ""
		sd.cachedClaims = nil
		sd.cachedClaimsErr = nil
		return nil, nil
	}

	if sd.cachedClaimsToken == token && (sd.cachedClaims != nil || sd.cachedClaimsErr != nil) {
		return sd.cachedClaims, sd.cachedClaimsErr
	}

	claims, err := parser(token)
	sd.cachedClaimsToken = token
	sd.cachedClaims = claims
	sd.cachedClaimsErr = err
	return claims, err
}

// getIDTokenUnsafe is GetIDToken with sessionMutex already held.
func (sd *SessionData) getIDTokenUnsafe() string {
	token, _ := sd.idTokenSession.Values["token"].(string)
	compressed, _ := sd.idTokenSession.Values["compressed"].(bool)

	if sd.manager == nil || sd.manager.chunkManager == nil {
		// No chunk manager in tests.
		return token
	}

	memoable := token != "" && !compressed && len(sd.idTokenChunks) == 0
	if memoable && token == sd.idTokenMemoRaw {
		return sd.idTokenMemo
	}

	result := sd.manager.chunkManager.GetToken(
		token,
		compressed,
		sd.idTokenChunks,
		IDTokenConfig,
	)

	validated := result.Token
	if result.Error != nil {
		validated = ""
	}
	if memoable {
		sd.idTokenMemoRaw, sd.idTokenMemo = token, validated
	}
	return validated
}

// getRefreshTokenUnsafe is GetRefreshToken with sessionMutex already held.
func (sd *SessionData) getRefreshTokenUnsafe() string {
	token, _ := sd.refreshSession.Values["token"].(string)
	compressed, _ := sd.refreshSession.Values["compressed"].(bool)

	if sd.manager == nil || sd.manager.chunkManager == nil {
		return token
	}

	result := sd.manager.chunkManager.GetToken(
		token,
		compressed,
		sd.refreshTokenChunks,
		RefreshTokenConfig,
	)

	if result.Error != nil {
		if token != "" && !compressed && len(sd.refreshTokenChunks) == 0 {
			if strings.Count(token, ".") != 2 {
				return token
			}
		}
		return ""
	}

	return result.Token
}

func (sd *SessionData) getUserIdentifierUnsafe() string {
	userIdentifier, _ := sd.mainSession.Values["user_identifier"].(string)
	return userIdentifier
}

func (sd *SessionData) getCSRFUnsafe() string {
	csrf, _ := sd.mainSession.Values["csrf"].(string)
	return csrf
}

func (sd *SessionData) getNonceUnsafe() string {
	nonce, _ := sd.mainSession.Values["nonce"].(string)
	return nonce
}

func (sd *SessionData) getCodeVerifierUnsafe() string {
	codeVerifier, _ := sd.mainSession.Values["code_verifier"].(string)
	return codeVerifier
}

func (sd *SessionData) getIncomingPathUnsafe() string {
	path, _ := sd.mainSession.Values["incoming_path"].(string)
	return path
}

func (sd *SessionData) getCreatedAtUnsafe() int64 {
	createdAt, _ := sd.mainSession.Values["created_at"].(int64)
	return createdAt
}

// getAccessTokenExpiresAtUnsafe returns the unix expiry, or 0 if unknown.
func (sd *SessionData) getAccessTokenExpiresAtUnsafe() int64 {
	if sd.mainSession == nil {
		return 0
	}
	exp, _ := sd.mainSession.Values[accessTokenExpiresAtKey].(int64)
	return exp
}

// GetAccessTokenExpiresAt returns the unix expiry recorded at login or refresh,
// or 0 if unknown.
func (sd *SessionData) GetAccessTokenExpiresAt() int64 {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	return sd.getAccessTokenExpiresAtUnsafe()
}

// SetAccessTokenExpiresAt records when token expires (unix seconds), but only
// if token is the stored access token: when SetAccessToken could not store it,
// the previous token keeps its own expiry. A value <= 0 clears it.
func (sd *SessionData) SetAccessTokenExpiresAt(token string, expiresAt int64) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	if sd.mainSession == nil || sd.accessSession == nil || token == "" {
		return
	}
	if !constantTimeStringCompare(sd.getAccessTokenUnsafe(), token) {
		return
	}
	if sd.getAccessTokenExpiresAtUnsafe() == expiresAt {
		return
	}
	sd.dirty = true
	if expiresAt <= 0 {
		sd.clearAccessTokenExpiryUnsafe()
		return
	}
	sd.mainSession.Values[accessTokenExpiresAtKey] = expiresAt
}

// clearAccessTokenExpiryUnsafe drops the expiry; call it whenever the stored
// access token changes.
func (sd *SessionData) clearAccessTokenExpiryUnsafe() {
	if sd.mainSession != nil {
		delete(sd.mainSession.Values, accessTokenExpiresAtKey)
	}
}

func (sd *SessionData) getRedirectCountUnsafe() int {
	count, _ := sd.mainSession.Values["redirect_count"].(int)
	return count
}

// SetIDToken stores the ID token, compressed and chunked when large. A rejected
// token leaves the previous one in place.
func (sd *SessionData) SetIDToken(token string) {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()

	if token != "" {
		dotCount := strings.Count(token, ".")
		if dotCount != 2 {
			sd.manager.logger.Errorf("CRITICAL: Attempt to store invalid JWT ID token format (dots: %d) - rejecting", dotCount)
			return
		}
	}

	if len(token) > 50*1024 {
		sd.manager.logger.Errorf("CRITICAL: ID token too large (%d bytes) - possible corruption, rejecting", len(token))
		return
	}
	currentIDToken := sd.getIDTokenUnsafe()
	if constantTimeStringCompare(currentIDToken, token) {
		return
	}
	sd.dirty = true

	if token == "" {
		if sd.idTokenSession != nil {
			sd.idTokenSession.Values["token"] = ""
			sd.idTokenSession.Values["compressed"] = false
		}
		return
	}

	compressed := compressToken(token)

	if compressed != token {
		testDecompressed := decompressToken(compressed)
		if testDecompressed != token {
			sd.manager.logger.Errorf("CRITICAL: ID token compression verification failed - storing uncompressed")
			compressed = token
		}
	}

	if len(compressed) <= maxCookieSize {
		// Single-cookie layout: nothing to validate, safe to swap.
		if sd.request != nil {
			sd.expireIDTokenChunksEnhanced(nil)
		}
		for k := range sd.idTokenChunks {
			delete(sd.idTokenChunks, k)
		}
		if sd.idTokenSession != nil {
			sd.idTokenSession.Values["token"] = compressed
			sd.idTokenSession.Values["compressed"] = (compressed != token)
		}
		return
	}

	// Validate every new chunk before touching session state, so an abort keeps the
	// previous token.
	chunks := splitIntoChunks(compressed, maxCookieSize)

	if len(chunks) == 0 {
		sd.manager.logger.Errorf("CRITICAL: Failed to create chunks for ID token")
		return
	}

	if len(chunks) > 50 {
		sd.manager.logger.Errorf("CRITICAL: Too many chunks (%d) for ID token - possible corruption", len(chunks))
		return
	}

	if sd.request == nil {
		sd.manager.logger.Errorf("CRITICAL: SetIDToken: sd.request is nil, cannot create chunk sessions")
		return
	}

	testReassembled := strings.Join(chunks, "")
	// One digest on every chunk catches a mix of authentic chunk sets at assembly
	// (see processChunkedToken).
	chunkIntegrity := fmt.Sprintf("%x", sha256.Sum256([]byte(testReassembled)))
	if testReassembled != compressed {
		sd.manager.logger.Errorf("CRITICAL: ID token chunk reassembly test failed")
		return
	}

	for i, chunkData := range chunks {
		if chunkData == "" {
			sd.manager.logger.Debug("Empty chunk data at index %d", i)
			return
		}
		if len(chunkData) > maxCookieSize {
			sd.manager.logger.Info("Chunk %d size %d exceeds maxCookieSize %d", i, len(chunkData), maxCookieSize)
			return
		}
		if !validateChunkSize(chunkData) {
			sd.manager.logger.Errorf("CRITICAL: ID token chunk %d will exceed browser cookie limits after encoding (raw size: %d)", i, len(chunkData))
			return
		}
	}

	// Expire the old chunks before filling the new ones: store.Get returns the same
	// cached object per name, so expiring afterwards would wipe the new values.
	sd.expireIDTokenChunksEnhanced(nil)
	for k := range sd.idTokenChunks {
		delete(sd.idTokenChunks, k)
	}
	if sd.idTokenSession != nil {
		sd.idTokenSession.Values["token"] = ""
		sd.idTokenSession.Values["compressed"] = (compressed != token)
	}

	for i, chunkData := range chunks {
		sessionName := fmt.Sprintf("%s_%d", sd.manager.idTokenCookieName(), i)

		session, err := sd.manager.writableSession(sd.request, sessionName)
		if err != nil {
			sd.manager.logger.Errorf("CRITICAL: Failed to get chunk session %s: %v", sessionName, err)
			return
		}

		session.Values["token_chunk"] = chunkData
		session.Values["compressed"] = (compressed != token)
		session.Values["chunk_created_at"] = time.Now().Unix()
		session.Values["token_total"] = len(chunks)
		session.Values["chunk_integrity"] = chunkIntegrity
		sd.idTokenChunks[i] = session
	}

	sd.manager.logger.Debugf("SUCCESS: Stored ID token in %d chunks", len(chunks))
}

// GetRedirectCount returns the redirects of the current auth flow.
func (sd *SessionData) GetRedirectCount() int {
	sd.sessionMutex.RLock()
	defer sd.sessionMutex.RUnlock()
	if count, ok := sd.mainSession.Values["redirect_count"].(int); ok {
		return count
	}
	return 0
}

// IncrementRedirectCount counts a redirect, to detect loops.
func (sd *SessionData) IncrementRedirectCount() {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	currentCount := sd.getRedirectCountUnsafe()
	sd.mainSession.Values["redirect_count"] = currentCount + 1
	sd.dirty = true
}

// ResetRedirectCount zeroes the counter.
func (sd *SessionData) ResetRedirectCount() {
	sd.sessionMutex.Lock()
	defer sd.sessionMutex.Unlock()
	sd.mainSession.Values["redirect_count"] = 0
	sd.dirty = true
}
