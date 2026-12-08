package traefikoidc

import (
	"fmt"
	"testing"
)

func TestMarkerQuota_FairEviction(t *testing.T) {
	t.Run("re-admit is a no-op", func(t *testing.T) {
		var q markerQuota
		if got := q.admit("s1", "a", 2); got != "" {
			t.Fatalf("admit a = %q", got)
		}
		if got := q.admit("s2", "a", 2); got != "" {
			t.Fatalf("re-admit a from other source = %q", got)
		}
		if got := q.admit("s1", "b", 2); got != "" {
			t.Fatalf("admit b = %q", got)
		}
		if got := q.admit("s1", "a", 2); got != "" {
			t.Fatalf("re-admit a = %q", got)
		}
		if n := q.len(); n != 2 {
			t.Fatalf("len = %d, want 2", n)
		}
	})

	t.Run("evicts oldest key of the largest source", func(t *testing.T) {
		var q markerQuota
		q.admit("victim", "v1", 4)
		q.admit("flood", "f1", 4)
		q.admit("flood", "f2", 4)
		q.admit("flood", "f3", 4)
		if got := q.admit("flood", "f4", 4); got != "f1" {
			t.Fatalf("evicted %q, want f1", got)
		}
		if got := q.admit("small", "s1", 4); got != "f2" {
			t.Fatalf("evicted %q, want f2 (largest source), not another source's key", got)
		}
	})

	t.Run("tie evicts the admitting source", func(t *testing.T) {
		var q markerQuota
		q.admit("a", "a1", 4)
		q.admit("a", "a2", 4)
		q.admit("b", "b1", 4)
		q.admit("b", "b2", 4)
		if got := q.admit("b", "b3", 4); got != "b1" {
			t.Fatalf("evicted %q, want b1", got)
		}
	})

	t.Run("limit respected and memory bounded", func(t *testing.T) {
		var q markerQuota
		for i := 0; i < 500; i++ {
			q.admit(fmt.Sprintf("s%d", i%7), fmt.Sprintf("k%d", i), 10)
			if q.len() > 10 {
				t.Fatalf("len = %d after %d admits, want <= 10", q.len(), i+1)
			}
		}
		if q.sources() > 7 {
			t.Fatalf("sources = %d, want <= 7", q.sources())
		}
	})
}
