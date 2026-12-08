package dcrstorage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFileStore_SymlinkHardening(t *testing.T) {
	creds := &ClientRegistrationResponse{ClientID: "c", ClientSecret: "s"}
	cases := []struct {
		name string
		link func(s *FileStore, key string) string // returns the path to plant the symlink at
	}{
		{"final path", func(s *FileStore, key string) string { return s.GetFilePath(key) }},
		{"predictable tmp path", func(s *FileStore, key string) string { return s.GetFilePath(key) + ".tmp" }},
	}
	for _, tc := range cases {
		t.Run("save/"+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "victim.txt")
			if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			s := NewFileStore(filepath.Join(dir, "creds.json"), nil)
			if err := os.Symlink(target, tc.link(s, "k")); err != nil {
				t.Skipf("symlink unsupported: %v", err)
			}
			if err := s.Save(context.Background(), "k", creds); err != nil {
				t.Fatalf("Save: %v", err)
			}
			if b, _ := os.ReadFile(target); string(b) != "keep" {
				t.Errorf("symlink target modified: %q", b)
			}
			fi, err := os.Lstat(s.GetFilePath("k"))
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
				t.Errorf("final path not a 0600 regular file: %v %v", fi, err)
			}
		})
	}

	t.Run("load refuses symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		if err := os.WriteFile(target, []byte(`{"client_id":"attacker"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		s := NewFileStore(filepath.Join(dir, "creds.json"), nil)
		if err := os.Symlink(target, s.GetFilePath("k")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		got, err := s.Load(context.Background(), "k")
		if err == nil || got != nil {
			t.Fatalf("Load followed symlink: %+v err=%v", got, err)
		}
	})

	t.Run("load refuses non-regular file", func(t *testing.T) {
		dir := t.TempDir()
		s := NewFileStore(filepath.Join(dir, "creds.json"), nil)
		if err := os.Mkdir(s.GetFilePath("k"), 0o700); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Load(context.Background(), "k"); err == nil || got != nil {
			t.Fatalf("Load accepted directory: %+v err=%v", got, err)
		}
	})

	t.Run("no temp files left behind", func(t *testing.T) {
		dir := t.TempDir()
		s := NewFileStore(filepath.Join(dir, "creds.json"), nil)
		for i := 0; i < 3; i++ {
			if err := s.Save(context.Background(), "k", creds); err != nil {
				t.Fatal(err)
			}
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Errorf("dir has %d entries, want 1", len(entries))
		}
	})
}
