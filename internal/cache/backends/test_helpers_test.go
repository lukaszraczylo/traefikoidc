package backends

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type TestLogger struct {
	t *testing.T
}

func NewTestLogger(t *testing.T) *TestLogger {
	return &TestLogger{t: t}
}

func (l *TestLogger) Debug(format string, args ...interface{}) {
	l.t.Logf("[DEBUG] "+format, args...)
}

func (l *TestLogger) Info(format string, args ...interface{}) {
	l.t.Logf("[INFO] "+format, args...)
}

func (l *TestLogger) Error(format string, args ...interface{}) {
	l.t.Logf("[ERROR] "+format, args...)
}

func (l *TestLogger) Debugf(format string, args ...interface{}) {
	l.Debug(format, args...)
}

func (l *TestLogger) Infof(format string, args ...interface{}) {
	l.Info(format, args...)
}

func (l *TestLogger) Errorf(format string, args ...interface{}) {
	l.Error(format, args...)
}

func (l *TestLogger) Warnf(format string, args ...interface{}) {
	l.t.Logf("[WARN] "+format, args...)
}

type MiniredisServer struct {
	server *miniredis.Miniredis
	client *redis.Client
}

func NewMiniredisServer(t *testing.T) *MiniredisServer {
	t.Helper()

	mr, err := miniredis.Run()
	require.NoError(t, err, "failed to start miniredis")

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})

	ctx := context.Background()
	err = client.Ping(ctx).Err()
	require.NoError(t, err, "failed to ping miniredis")

	t.Cleanup(func() {
		client.Close()
		mr.Close()
	})

	return &MiniredisServer{
		server: mr,
		client: client,
	}
}

func (m *MiniredisServer) GetAddr() string {
	return m.server.Addr()
}

func (m *MiniredisServer) GetClient() *redis.Client {
	return m.client
}

func (m *MiniredisServer) FastForward(d time.Duration) {
	m.server.FastForward(d)
}

func (m *MiniredisServer) FlushAll() {
	m.server.FlushAll()
}

func (m *MiniredisServer) SetError(err string) {
	m.server.SetError(err)
}

func (m *MiniredisServer) ClearError() {
	m.server.SetError("")
}

func (m *MiniredisServer) CheckKeys() []string {
	return m.server.Keys()
}

func (m *MiniredisServer) Close() {
	m.server.Close()
}

func (m *MiniredisServer) Restart() {
	m.server.Restart()
}

type TestConfig struct {
	MaxSize         int
	DefaultTTL      time.Duration
	CleanupInterval time.Duration
	EnableMetrics   bool
}

func DefaultTestConfig() *TestConfig {
	return &TestConfig{
		MaxSize:         100,
		DefaultTTL:      5 * time.Minute,
		CleanupInterval: 1 * time.Second,
		EnableMetrics:   true,
	}
}

func GenerateTestData(count int) map[string][]byte {
	data := make(map[string][]byte, count)
	for i := 0; i < count; i++ {
		key := fmt.Sprintf("test-key-%d", i)
		value := []byte(fmt.Sprintf("test-value-%d", i))
		data[key] = value
	}
	return data
}

func GenerateLargeValue(sizeBytes int) []byte {
	return make([]byte, sizeBytes)
}

func AssertCacheStats(t *testing.T, stats map[string]interface{}, expectedHits, expectedMisses int64) {
	t.Helper()

	hits, ok := stats["hits"].(int64)
	require.True(t, ok, "hits should be int64")
	require.Equal(t, expectedHits, hits, "unexpected hit count")

	misses, ok := stats["misses"].(int64)
	require.True(t, ok, "misses should be int64")
	require.Equal(t, expectedMisses, misses, "unexpected miss count")
}

func WaitForCondition(t *testing.T, timeout time.Duration, checkInterval time.Duration, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(checkInterval)
	}
	t.Fatal("timeout waiting for condition")
}

func AssertEventuallyExpires(t *testing.T, backend CacheBackend, ctx context.Context, key string, maxWait time.Duration) {
	t.Helper()

	WaitForCondition(t, maxWait, 100*time.Millisecond, func() bool {
		_, _, exists, err := backend.Get(ctx, key)
		return err == nil && !exists
	})
}
