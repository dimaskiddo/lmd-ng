//go:build !windows

package util

// RestrictDir limits dir to administrators. POSIX modes already do that for
// the folders this is called on, so there is nothing more to set.
func RestrictDir(string) error { return nil }
