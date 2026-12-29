package pool

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestManager_Singleton(t *testing.T) {
	manager1 := Get()
	manager2 := Get()

	if manager1 != manager2 {
		t.Error("Get() should return the same instance (singleton)")
	}

	if manager1 == nil {
		t.Error("Get() should not return nil")
	}
}

func TestManager_BufferPools(t *testing.T) {
	manager := Get()

	tests := []struct {
		name     string
		sizeHint int
		expected int // expected capacity range
	}{
		{"small buffer", 512, 1024},
		{"medium buffer", 2048, 4096},
		{"large buffer", 6144, 8192},
		{"xl buffer", 12288, 16384},
		{"oversized buffer", 32768, 32768}, // Should create new buffer
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buf := manager.GetBuffer(test.sizeHint)
			if buf == nil {
				t.Error("GetBuffer should not return nil")
			}

			if buf.Cap() < test.sizeHint {
				t.Errorf("Buffer capacity %d is less than size hint %d", buf.Cap(), test.sizeHint)
			}

			buf.WriteString("test data")
			if buf.String() != "test data" {
				t.Error("Buffer should contain written data")
			}

			manager.PutBuffer(buf)

			buf2 := manager.GetBuffer(test.sizeHint)
			if buf2.Len() != 0 {
				t.Error("Buffer from pool should be reset")
			}
		})
	}
}

func TestManager_PutBuffer_Nil(t *testing.T) {
	manager := Get()
	manager.PutBuffer(nil)
}

func TestManager_PutBuffer_Oversized(t *testing.T) {
	manager := Get()
	manager.ResetStats()

	buf := bytes.NewBuffer(make([]byte, 0, 40000))
	manager.PutBuffer(buf)

	stats := manager.GetStats()
	if stats.OversizedRejects == 0 {
		t.Error("Oversized buffer should be rejected")
	}
}

func TestManager_GzipPools(t *testing.T) {
	manager := Get()

	writer := manager.GetGzipWriter()
	if writer == nil {
		t.Error("GetGzipWriter should not return nil")
	}

	var buf bytes.Buffer
	writer.Reset(&buf)
	writer.Write([]byte("test data"))
	writer.Close()

	if buf.Len() == 0 {
		t.Error("Gzip writer should have written compressed data")
	}

	manager.PutGzipWriter(writer)

	reader := manager.GetGzipReader()
	// Reader might be nil from pool initially
	if reader != nil {
		manager.PutGzipReader(reader)
	}
}

func TestManager_GzipPools_Nil(t *testing.T) {
	manager := Get()

	manager.PutGzipWriter(nil)
	manager.PutGzipReader(nil)
}

func TestManager_StringBuilderPool(t *testing.T) {
	manager := Get()

	sb := manager.GetStringBuilder()
	if sb == nil {
		t.Error("GetStringBuilder should not return nil")
	}

	if sb.Len() != 0 {
		t.Error("String builder from pool should be reset")
	}

	sb.WriteString("test")
	sb.WriteString(" data")
	if sb.String() != "test data" {
		t.Error("String builder should contain written data")
	}

	manager.PutStringBuilder(sb)

	sb2 := manager.GetStringBuilder()
	if sb2.Len() != 0 {
		t.Error("String builder from pool should be reset")
	}
}

func TestManager_StringBuilderPool_Nil(t *testing.T) {
	manager := Get()
	manager.PutStringBuilder(nil)
}

func TestManager_StringBuilderPool_Oversized(t *testing.T) {
	manager := Get()
	manager.ResetStats()

	sb := &strings.Builder{}
	sb.Grow(20000)
	sb.WriteString("test")

	manager.PutStringBuilder(sb)

	stats := manager.GetStats()
	if stats.OversizedRejects == 0 {
		t.Error("Oversized string builder should be rejected")
	}
}

func TestManager_JWTBufferPool(t *testing.T) {
	manager := Get()

	jwtBuf := manager.GetJWTBuffer()
	if jwtBuf == nil {
		t.Error("GetJWTBuffer should not return nil")
		return
	}

	if jwtBuf.Header == nil || jwtBuf.Payload == nil || jwtBuf.Signature == nil {
		t.Error("JWT buffer should have all fields initialized")
	}

	if len(jwtBuf.Header) != 0 || len(jwtBuf.Payload) != 0 || len(jwtBuf.Signature) != 0 {
		t.Error("JWT buffer from pool should be reset")
	}

	jwtBuf.Header = append(jwtBuf.Header, []byte("header")...)
	jwtBuf.Payload = append(jwtBuf.Payload, []byte("payload")...)
	jwtBuf.Signature = append(jwtBuf.Signature, []byte("signature")...)

	manager.PutJWTBuffer(jwtBuf)

	jwtBuf2 := manager.GetJWTBuffer()
	if len(jwtBuf2.Header) != 0 || len(jwtBuf2.Payload) != 0 || len(jwtBuf2.Signature) != 0 {
		t.Error("JWT buffer from pool should be reset")
	}
}

func TestManager_JWTBufferPool_Nil(t *testing.T) {
	manager := Get()
	manager.PutJWTBuffer(nil)
}

func TestManager_JWTBufferPool_Oversized(t *testing.T) {
	manager := Get()
	manager.ResetStats()

	jwtBuf := &JWTBuffer{
		Header:    make([]byte, 0, 3000),  // Over 2048 limit
		Payload:   make([]byte, 0, 10000), // Over 8192 limit
		Signature: make([]byte, 0, 3000),  // Over 2048 limit
	}

	manager.PutJWTBuffer(jwtBuf)

	stats := manager.GetStats()
	if stats.OversizedRejects == 0 {
		t.Error("Oversized JWT buffer should be rejected")
	}
}

func TestManager_HTTPResponsePool(t *testing.T) {
	manager := Get()

	buf := manager.GetHTTPResponseBuffer()
	if buf == nil {
		t.Error("GetHTTPResponseBuffer should not return nil")
	}

	if len(buf) != 0 {
		t.Error("HTTP buffer from pool should be empty")
	}

	buf = append(buf, []byte("HTTP response data")...)

	manager.PutHTTPResponseBuffer(buf)

	buf2 := manager.GetHTTPResponseBuffer()
	if len(buf2) != 0 {
		t.Error("HTTP buffer from pool should be reset")
	}
}

func TestManager_HTTPResponsePool_Nil(t *testing.T) {
	manager := Get()
	manager.PutHTTPResponseBuffer(nil)
}

func TestManager_HTTPResponsePool_Oversized(t *testing.T) {
	manager := Get()
	manager.ResetStats()

	buf := make([]byte, 0, 40000)
	manager.PutHTTPResponseBuffer(buf)

	stats := manager.GetStats()
	if stats.OversizedRejects == 0 {
		t.Error("Oversized HTTP buffer should be rejected")
	}
}

func TestManager_ByteSlicePool(t *testing.T) {
	manager := Get()

	tests := []int{256, 512, 1024, 2048, 4096, 8192, 16384}

	for _, size := range tests {
		t.Run(strings.Join([]string{"size", string(rune(size))}, "_"), func(t *testing.T) {
			slice := manager.GetByteSlice(size)
			if slice == nil {
				t.Error("GetByteSlice should not return nil")
			}

			if len(slice) != size {
				t.Errorf("Byte slice length %d != requested size %d", len(slice), size)
			}

			if cap(slice) < size {
				t.Errorf("Byte slice capacity %d < requested size %d", cap(slice), size)
			}

			copy(slice, []byte("test data"))

			manager.PutByteSlice(slice)
		})
	}
}

func TestManager_ByteSlicePool_CustomSize(t *testing.T) {
	manager := Get()

	slice := manager.GetByteSlice(300)
	if slice == nil {
		t.Error("GetByteSlice should not return nil")
	}

	if len(slice) != 300 {
		t.Errorf("Byte slice length %d != requested size 300", len(slice))
	}

	if cap(slice) < 300 {
		t.Error("Byte slice capacity should be at least 300")
	}

	manager.PutByteSlice(slice)
}

func TestManager_ByteSlicePool_Nil(t *testing.T) {
	manager := Get()
	manager.PutByteSlice(nil)
}

func TestManager_ByteSlicePool_Oversized(t *testing.T) {
	manager := Get()

	slice := make([]byte, 100000)

	manager.PutByteSlice(slice)
}

func TestManager_Stats(t *testing.T) {
	manager := Get()
	manager.ResetStats()

	initialStats := manager.GetStats()
	if initialStats.BufferGets != 0 || initialStats.BufferPuts != 0 {
		t.Error("Stats should be zero after reset")
	}

	buf := manager.GetBuffer(1024)
	manager.PutBuffer(buf)

	writer := manager.GetGzipWriter()
	manager.PutGzipWriter(writer)

	sb := manager.GetStringBuilder()
	manager.PutStringBuilder(sb)

	jwtBuf := manager.GetJWTBuffer()
	manager.PutJWTBuffer(jwtBuf)

	httpBuf := manager.GetHTTPResponseBuffer()
	manager.PutHTTPResponseBuffer(httpBuf)

	stats := manager.GetStats()
	if stats.BufferGets == 0 || stats.BufferPuts == 0 {
		t.Error("Buffer stats should be incremented")
	}
	if stats.GzipGets == 0 || stats.GzipPuts == 0 {
		t.Error("Gzip stats should be incremented")
	}
	if stats.StringGets == 0 || stats.StringPuts == 0 {
		t.Error("String stats should be incremented")
	}
	if stats.JWTGets == 0 || stats.JWTPuts == 0 {
		t.Error("JWT stats should be incremented")
	}
	if stats.HTTPGets == 0 || stats.HTTPPuts == 0 {
		t.Error("HTTP stats should be incremented")
	}
}

func TestManager_ResetStats(t *testing.T) {
	manager := Get()

	buf := manager.GetBuffer(1024)
	manager.PutBuffer(buf)

	stats := manager.GetStats()
	if stats.BufferGets == 0 {
		t.Error("Stats should be non-zero before reset")
	}

	manager.ResetStats()

	resetStats := manager.GetStats()
	if resetStats.BufferGets != 0 || resetStats.BufferPuts != 0 {
		t.Error("Stats should be zero after reset")
	}
}

func TestManager_ConcurrentAccess(t *testing.T) {
	manager := Get()
	manager.ResetStats()

	var wg sync.WaitGroup
	numGoroutines := 50
	operationsPerGoroutine := 10

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < operationsPerGoroutine; j++ {
				buf := manager.GetBuffer(1024)
				buf.WriteString("test")
				manager.PutBuffer(buf)

				sb := manager.GetStringBuilder()
				sb.WriteString("test")
				manager.PutStringBuilder(sb)

				jwtBuf := manager.GetJWTBuffer()
				jwtBuf.Header = append(jwtBuf.Header, byte(j))
				manager.PutJWTBuffer(jwtBuf)

				slice := manager.GetByteSlice(256)
				slice[0] = byte(j)
				manager.PutByteSlice(slice)
			}
		}()
	}

	wg.Wait()

	stats := manager.GetStats()
	expectedOps := uint64(numGoroutines * operationsPerGoroutine)
	if stats.BufferGets < expectedOps || stats.StringGets < expectedOps || stats.JWTGets < expectedOps {
		t.Error("Some operations may have failed during concurrent access")
	}
}

func TestGlobalConvenienceFunctions(t *testing.T) {
	buf := Buffer(1024)
	if buf == nil {
		t.Error("Buffer() should not return nil")
	}
	buf.WriteString("test")
	ReturnBuffer(buf)

	writer := GzipWriter()
	if writer == nil {
		t.Error("GzipWriter() should not return nil")
	}
	ReturnGzipWriter(writer)

	sb := StringBuilder()
	if sb == nil {
		t.Error("StringBuilder() should not return nil")
	}
	sb.WriteString("test")
	ReturnStringBuilder(sb)

	jwtBuf := JWTBuffers()
	if jwtBuf == nil {
		t.Error("JWTBuffers() should not return nil")
	}
	ReturnJWTBuffers(jwtBuf)

	httpBuf := HTTPBuffer()
	if httpBuf == nil {
		t.Error("HTTPBuffer() should not return nil")
	}
	ReturnHTTPBuffer(httpBuf)

	slice := ByteSlice(256)
	if slice == nil {
		t.Error("ByteSlice() should not return nil")
	}
	if len(slice) != 256 {
		t.Error("ByteSlice() should return correct size")
	}
	ReturnByteSlice(slice)
}

func BenchmarkManager_GetBuffer(b *testing.B) {
	manager := Get()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		buf := manager.GetBuffer(1024)
		manager.PutBuffer(buf)
	}
}

func BenchmarkManager_GetStringBuilder(b *testing.B) {
	manager := Get()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		sb := manager.GetStringBuilder()
		manager.PutStringBuilder(sb)
	}
}

func BenchmarkManager_GetJWTBuffer(b *testing.B) {
	manager := Get()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		jwtBuf := manager.GetJWTBuffer()
		manager.PutJWTBuffer(jwtBuf)
	}
}

func BenchmarkManager_GetByteSlice(b *testing.B) {
	manager := Get()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		slice := manager.GetByteSlice(1024)
		manager.PutByteSlice(slice)
	}
}

func BenchmarkManager_ConcurrentAccess(b *testing.B) {
	manager := Get()
	b.ResetTimer()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			buf := manager.GetBuffer(1024)
			buf.WriteString("test")
			manager.PutBuffer(buf)
		}
	})
}
