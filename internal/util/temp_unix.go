//go:build !windows

package util

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// IsLockFilePath reports whether path is an Emacs interlock: a ".#" symlink.
// A regular file with that name is not exempt, since a web server serves it
// like any other.
func IsLockFilePath(path string) bool {
	if !strings.HasPrefix(filepath.Base(path), ".#") {
		return false
	}

	info, err := os.Lstat(path)

	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// IsUnlinked reports whether the file has no directory entry left (Nlink == 0):
// nothing can open it again by name, so there is nothing to scan.
func IsUnlinked(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)

	return ok && stat.Nlink == 0
}
