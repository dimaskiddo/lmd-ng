//go:build windows

package util

import "os"

// IsLockFilePath returns true if the path is a known editor/tool lock file.
// The .#* convention is Unix-specific (Emacs, GnuPG). On Windows, this
// pattern is not used, so we return false for all paths.
func IsLockFilePath(_ string) bool {
	return false
}

// IsUnlinked is always false: Windows has no link count to read.
func IsUnlinked(os.FileInfo) bool { return false }
