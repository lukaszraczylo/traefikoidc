package traefikoidc

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func gzipB64(t *testing.T, plain string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// Two saves of one session give chunk sets that must not be combined, even
// when both hold the same payload.
func TestMixedSaveChunksAreRejected(t *testing.T) {
	p := newSecIdP(t)
	s := newSecPlugin(t, p, nil)
	p.mu.Lock()
	token := p.tokenLocked(t, "client", time.Now().Add(time.Hour), map[string]any{"pad": randomHex(1500)})
	p.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/app", nil)
	session, err := s.sessionManager.GetSession(req)
	if err != nil {
		t.Fatal(err)
	}
	defer session.returnToPoolSafely()
	if err := session.SetAuthenticated(true); err != nil {
		t.Fatal(err)
	}
	session.SetUserIdentifier("alice@example.com")
	session.SetIDToken(token)
	session.SetAccessToken(token)
	session.useCombinedStorage = true // as after the first round trip
	var saves [2]secJar
	for i := range saves {
		rec := httptest.NewRecorder()
		if err := session.Save(req, rec); err != nil {
			t.Fatal(err)
		}
		saves[i] = secJar{}
		saves[i].add(rec)
	}
	second := s.sessionManager.combinedChunkCookieName(1)
	if _, ok := saves[0][second]; !ok {
		t.Fatal("session needs at least two chunks")
	}
	for i, jar := range saves {
		if _, hit := s.do(http.MethodGet, "/app", jar.clone(), secHTML); !hit {
			t.Fatalf("unmixed save %d rejected", i)
		}
	}
	mixed := saves[0].clone()
	mixed[second] = saves[1][second]
	if r, hit := s.do(http.MethodGet, "/app", mixed, secHTML); hit {
		t.Errorf("chunks of two saves accepted: %d", r.Code)
	}
}

// writeChunks seals chunk cookies with chosen metadata, as this or an earlier
// release would write them.
func writeChunks(t *testing.T, sm *SessionManager, chunks []string, stamps []map[string]string) *http.Request {
	t.Helper()
	in := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	rec := httptest.NewRecorder()
	for i, data := range chunks {
		c, err := sm.store.Get(in, sm.combinedChunkCookieName(i))
		if err != nil {
			t.Fatal(err)
		}
		c.Values["d"], c.Values["n"], c.Values["i"] = data, len(chunks), i
		for k, v := range stamps[i] {
			c.Values[k] = v
		}
		if err := c.Save(in, rec); err != nil {
			t.Fatal(err)
		}
	}
	out := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	for _, c := range rec.Result().Cookies() {
		out.AddCookie(c)
	}
	return out
}

func TestChunkStampValidation(t *testing.T) {
	sm, err := NewSessionManager("0123456789abcdef0123456789abcdef", false, "", "", 0, NewLogger("error"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sm.Shutdown() })

	now := time.Now().Unix()
	pad := randomHex(1500)
	whole := func(user string) []string {
		data, err := compressCombinedPayload(&combinedSessionPayload{Au: true, Ui: user, Ca: now, A: pad})
		if err != nil {
			t.Fatal(err)
		}
		return splitCombinedIntoChunks(data, maxCookieSize)
	}
	a, b := whole("alice"), whole("bob")
	if len(a) < 2 || len(a) != len(b) {
		t.Fatalf("need equal multi-chunk sets, got %d and %d", len(a), len(b))
	}
	stamp := func(id, data string) map[string]string {
		return map[string]string{"g": id, "h": chunkDigest(data)}
	}
	full := strings.Join(a, "")
	same := func(m map[string]string) []map[string]string {
		out := make([]map[string]string, len(a))
		for i := range out {
			out[i] = m
		}
		return out
	}
	mixedStamps := same(stamp("one", full))
	mixedStamps[1] = stamp("two", full)
	oneUnstamped := same(stamp("one", full))
	oneUnstamped[1] = nil
	mixedData := append([]string{a[0]}, b[1:]...)

	cases := []struct {
		name   string
		chunks []string
		stamps []map[string]string
		want   bool
	}{
		{"stamped", a, same(stamp("one", full)), true},
		{"earlier release", a, same(nil), true},
		{"different save ids", a, mixedStamps, false},
		{"one chunk unstamped", a, oneUnstamped, false},
		// An earlier release rewrites d, n and i and keeps the old g and h.
		{"rewritten under an old stamp", b, same(stamp("one", full)), true},
		{"rewritten under an old stamp, one chunk from another save id", b, mixedStamps, false},
		{"old stamp, data of two saves mixed", mixedData, same(stamp("one", full)), false},
		{"id without digest", a, same(map[string]string{"g": "one"}), false},
		{"digest without id", a, same(map[string]string{"h": chunkDigest(full)}), false},
		{"earlier release, two users mixed", mixedData, same(nil), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			session, err := sm.GetSession(writeChunks(t, sm, c.chunks, c.stamps))
			if err != nil {
				t.Fatal(err)
			}
			defer session.returnToPoolSafely()
			if got := session.GetAuthenticated(); got != c.want {
				t.Errorf("authenticated=%v, want %v", got, c.want)
			}
		})
	}
}

// Decompression must fail above its size cap and on a wrong checksum.
func TestDecompressionFailsInsteadOfTruncating(t *testing.T) {
	sm, err := NewSessionManager("0123456789abcdef0123456789abcdef", false, "", "", 0, NewLogger("error"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sm.Shutdown() })

	overCap := gzipB64(t, `{"au":true}`+strings.Repeat(" ", 600*1024))
	if _, err := decompressCombinedPayload(overCap, &sm.gzipReaders); err == nil {
		t.Error("oversized payload was truncated, want an error")
	}
	if _, err := decompressCombinedPayload(gzipB64(t, `{"au":true}`), &sm.gzipReaders); err != nil {
		t.Errorf("valid payload rejected: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(gzipB64(t, `{"au":true}`))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-8] ^= 0xff // CRC-32 trailer
	if _, err := decompressCombinedPayload(base64.StdEncoding.EncodeToString(raw), &sm.gzipReaders); err == nil {
		t.Error("wrong checksum accepted")
	}

	token := gzipB64(t, "a.b."+strings.Repeat("c", 600*1024))
	if got := decompressToken(token); got != token {
		t.Errorf("oversized token was truncated to %d bytes", len(got))
	}
}
