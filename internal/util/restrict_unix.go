//go:build !windows

package util

// RestrictDir limits dir to administrators. POSIX modes already do that for
// the folders this is called on, so there is nothing more to set.
func RestrictDir(string) error { return nil }

// RestrictDirReadable limits who may write dir to administrators, leaving it
// readable. POSIX modes already do that for the folders this is called on.
func RestrictDirReadable(string) error { return nil }
