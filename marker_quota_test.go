package traefikoidc

import (
	"testing"
	"time"
)

func TestMarkerQuota(t *testing.T) {
	t.Run("refuses over the source limit and keeps held keys", func(t *testing.T) {
		var q markerQuota
		if !q.admit("s1", "a", time.Hour, 1, 10) {
			t.Fatal("first key refused")
		}
		if q.admit("s1", "b", time.Hour, 1, 10) {
			t.Fatal("key over the source limit admitted")
		}
		if !q.admit("s2", "c", time.Hour, 1, 10) {
			t.Fatal("another source refused")
		}
		if !q.admit("s1", "a", time.Hour, 1, 10) {
			t.Fatal("held key refused")
		}
	})

	t.Run("refuses over the total limit", func(t *testing.T) {
		var q markerQuota
		q.admit("s1", "a", time.Hour, 10, 1)
		if q.admit("s2", "b", time.Hour, 10, 1) {
			t.Fatal("key over the total limit admitted")
		}
		if _, held := q.held["a"]; !held {
			t.Fatal("held key removed")
		}
	})

	t.Run("release frees a slot", func(t *testing.T) {
		var q markerQuota
		q.release("missing")
		q.admit("s1", "a", time.Hour, 1, 1)
		q.release("a")
		if len(q.held) != 0 || len(q.bySrc) != 0 {
			t.Fatalf("held=%d sources=%d after release", len(q.held), len(q.bySrc))
		}
		if !q.admit("s1", "b", time.Hour, 1, 1) {
			t.Fatal("slot not freed")
		}
	})

	t.Run("expired keys free their slots", func(t *testing.T) {
		var q markerQuota
		q.admit("s1", "a", -time.Second, 1, 1)
		if !q.admit("s2", "b", time.Hour, 1, 1) {
			t.Fatal("expired key still counted")
		}
	})

	t.Run("zero limit admits nothing", func(t *testing.T) {
		var q markerQuota
		if q.admit("s1", "a", time.Hour, 0, 0) {
			t.Fatal("admitted with a zero limit")
		}
	})
}
