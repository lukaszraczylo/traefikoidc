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

	t.Run("all single-marker sources: earliest source loses, not lowest name", func(t *testing.T) {
		var q markerQuota
		q.admit("z", "z1", 3)
		q.admit("a", "a1", 3)
		q.admit("m", "m1", 3)
		if got := q.admit("b", "b1", 3); got != "z1" {
			t.Fatalf("evicted %q, want z1 (earliest source)", got)
		}
		if got := q.admit("c", "c1", 3); got != "a1" {
			t.Fatalf("evicted %q, want a1", got)
		}
		if q.len() != 3 || q.sources() != 3 {
			t.Fatalf("len=%d sources=%d, want 3/3", q.len(), q.sources())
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

func BenchmarkMarkerQuotaAdmitFull(b *testing.B) {
	for _, sources := range []int{1000, 1} {
		b.Run(fmt.Sprintf("keys1000_sources%d", sources), func(b *testing.B) {
			var q markerQuota
			for i := 0; i < 1000; i++ {
				q.admit(fmt.Sprintf("s%d", i%sources), fmt.Sprintf("seed%d", i), 1000)
			}
			keys := make([]string, b.N)
			for i := range keys {
				keys[i] = fmt.Sprintf("k%d", i)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				q.admit(fmt.Sprintf("s%d", i%sources), keys[i], 1000)
			}
		})
	}
}
