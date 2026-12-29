package backends

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A nested "-ERR" inside an array must not stop the read: unread elements would
// become the next command's reply.
func TestRESPReader_ReadArray_NestedCommandErrorDrainsAllElements(t *testing.T) {
	// +PONG stands for the next command's reply.
	input := "*3\r\n$3\r\nfoo\r\n-ERR boom\r\n$3\r\nbar\r\n+PONG\r\n"
	reader := NewRESPReader(strings.NewReader(input))

	result, err := reader.ReadResponse()
	require.NoError(t, err, "a nested command-error reply must not fail the whole array read")

	arr, ok := result.([]interface{})
	require.True(t, ok, "expected an array result, got %T", result)
	require.Len(t, arr, 3, "all three array elements must be present, including the one after the nested error")

	assert.Equal(t, "foo", arr[0])

	elemErr, ok := arr[1].(error)
	require.True(t, ok, "the nested error element must be stored as an error value, got %T", arr[1])
	assert.True(t, errors.Is(elemErr, ErrCommandReply), "want ErrCommandReply, got %v", elemErr)

	assert.Equal(t, "bar", arr[2], "the element after the nested error must still be read off the wire")

	// The reader must now be at the next reply.
	next, err := reader.ReadResponse()
	require.NoError(t, err, "the connection must not be desynced by the nested error")
	assert.Equal(t, "PONG", next, "next command's reply must not be corrupted by unread array elements")
}

// A real IO or protocol error inside an array still aborts the read.
func TestRESPReader_ReadArray_NestedIOErrorStillAborts(t *testing.T) {
	// Truncated bulk string: an IO error, not a command-error reply.
	input := "*2\r\n$3\r\nfoo\r\n$5\r\n"
	reader := NewRESPReader(strings.NewReader(input))

	_, err := reader.ReadResponse()
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrCommandReply), "a truncated bulk string is an IO error, not a command-error reply")
}

// A nested "$-1" is not a connection error: readArray stores nil and reads on.
func TestRESPReader_ReadArray_NestedNilBulkStringDrainsAllElements(t *testing.T) {
	// +PONG stands for the next command's reply.
	input := "*3\r\n$3\r\nfoo\r\n$-1\r\n$3\r\nbar\r\n+PONG\r\n"
	reader := NewRESPReader(strings.NewReader(input))

	result, err := reader.ReadResponse()
	require.NoError(t, err, "a nested nil bulk string must not fail the whole array read")

	arr, ok := result.([]interface{})
	require.True(t, ok, "expected an array result, got %T", result)
	require.Len(t, arr, 3, "all three array elements must be present, including the one after the nested nil")

	assert.Equal(t, "foo", arr[0])
	assert.Nil(t, arr[1], "the nested nil bulk string must be stored as a nil element")
	assert.Equal(t, "bar", arr[2], "the element after the nested nil must still be read off the wire")

	// The reader must now be at the next reply.
	next, err := reader.ReadResponse()
	require.NoError(t, err, "the connection must not be desynced by the nested nil bulk string")
	assert.Equal(t, "PONG", next, "next command's reply must not be corrupted by unread array elements")
}

// Same for a nested "*-1".
func TestRESPReader_ReadArray_NestedNilArrayDrainsAllElements(t *testing.T) {
	// +PONG stands for the next command's reply.
	input := "*3\r\n$3\r\nfoo\r\n*-1\r\n$3\r\nbar\r\n+PONG\r\n"
	reader := NewRESPReader(strings.NewReader(input))

	result, err := reader.ReadResponse()
	require.NoError(t, err, "a nested nil array must not fail the whole array read")

	arr, ok := result.([]interface{})
	require.True(t, ok, "expected an array result, got %T", result)
	require.Len(t, arr, 3, "all three array elements must be present, including the one after the nested nil")

	assert.Equal(t, "foo", arr[0])
	assert.Nil(t, arr[1], "the nested nil array must be stored as a nil element")
	assert.Equal(t, "bar", arr[2], "the element after the nested nil must still be read off the wire")

	// The reader must now be at the next reply.
	next, err := reader.ReadResponse()
	require.NoError(t, err, "the connection must not be desynced by the nested nil array")
	assert.Equal(t, "PONG", next, "next command's reply must not be corrupted by unread array elements")
}

// TestRESPReader_ReadArray_TopLevelNilBulkStringStillErrors ensures the
// top-level "$-1" contract is unchanged: only a nested nil is absorbed as
// an element, a top-level nil bulk string still returns ErrNilResponse.
func TestRESPReader_ReadArray_TopLevelNilBulkStringStillErrors(t *testing.T) {
	reader := NewRESPReader(strings.NewReader("$-1\r\n"))
	_, err := reader.ReadResponse()
	assert.True(t, errors.Is(err, ErrNilResponse), "want ErrNilResponse, got %v", err)
}

// TestRESPReader_ReadArray_TopLevelNilArrayStillErrors ensures the
// top-level "*-1" contract is unchanged: only a nested nil is absorbed as
// an element, a top-level nil array still returns ErrNilResponse.
func TestRESPReader_ReadArray_TopLevelNilArrayStillErrors(t *testing.T) {
	reader := NewRESPReader(strings.NewReader("*-1\r\n"))
	_, err := reader.ReadResponse()
	assert.True(t, errors.Is(err, ErrNilResponse), "want ErrNilResponse, got %v", err)
}
