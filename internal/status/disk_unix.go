//go:build unix

package status

import "golang.org/x/sys/unix"

// freeBytes returns the space available to unprivileged writers at path.
func freeBytes(path string) (uint64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, false
	}

	return uint64(st.Bavail) * uint64(st.Bsize), true //nolint:gosec // both are non-negative
}
