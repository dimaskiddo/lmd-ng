//go:build !windows

package util

import (
	"os"
	"syscall"
)

// Untrusted reports whether a root process should refuse the file.
func Untrusted(info os.FileInfo) bool {
	if os.Geteuid() != 0 {
		return false
	}

	st, ok := info.Sys().(*syscall.Stat_t)

	return !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0
}
