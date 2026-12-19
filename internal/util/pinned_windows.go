//go:build windows

package util

import "path/filepath"

// ResolveChecked follows symlinks. Windows has no per-link owner rule here:
// creating a symlink needs a privilege ordinary users do not hold.
func ResolveChecked(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}
