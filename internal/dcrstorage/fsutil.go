package dcrstorage

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// maxRecordBytes bounds a credentials record read from disk.
const maxRecordBytes = 1 << 20

// WriteFileAtomic writes data with mode 0600 through a random temp file in the
// target directory and renames it over path. Rename replaces a symlink at path
// instead of writing through it, and CreateTemp's O_EXCL refuses a pre-placed
// temp name.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// ReadRegularFile reads path and refuses symlinks and non-regular files.
// A missing file returns an error for which os.IsNotExist is true.
func ReadRegularFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read %s: not a regular file", path)
	}
	// #nosec G304 -- path comes from trusted config; Lstat above rejects symlinks
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// Guards the window between Lstat and Open: the opened file must be the one checked.
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(fi, opened) {
		return nil, fmt.Errorf("refusing to read %s: file changed during open", path)
	}
	return io.ReadAll(io.LimitReader(f, maxRecordBytes))
}
