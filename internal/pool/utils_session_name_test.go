package pool

import "testing"

// The single-digit fast path covers only 0..9: a negative index must not give a
// non-digit.
func TestBuildSessionNameIndexes(t *testing.T) {
	cases := map[int]string{0: "base_0", 3: "base_3", 9: "base_9", 10: "base_10", 42: "base_42", -1: "base_-1", -7: "base_-7"}
	for index, want := range cases {
		if got := BuildSessionName("base", index); got != want {
			t.Errorf("BuildSessionName(%q, %d) = %q, want %q", "base", index, got, want)
		}
	}
}
