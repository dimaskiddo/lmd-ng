package util

import (
	"os"
	"path/filepath"
	"runtime"
)

// WriteFileAtomic writes data to path through a temp file in the same
// directory, so readers never observe a partial file, and syncs the directory
// so the rename survives a crash.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, ".lmd-*.tmp") // short name: path may already be near NAME_MAX
	if err != nil {
		return err
	}

	tmpPath := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}

	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}

	if err := tmp.Chmod(perm); err != nil {
		return fail(err)
	}

	if err := tmp.Sync(); err != nil {
		return fail(err)
	}

	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}

	syncDir(dir)

	return nil
}

// syncDir flushes a directory entry. It is best effort: the file is already in
// place, and Windows cannot sync a directory.
func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}

	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
