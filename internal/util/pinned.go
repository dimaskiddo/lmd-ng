package util

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnsafePath is returned when a path crosses a symlink that its owner may
// not point elsewhere, or changed while it was being pinned.
var ErrUnsafePath = errors.New("unsafe path")

// PinDir resolves dir and opens it as an os.Root, so later operations name
// entries inside that one directory and cannot be redirected by swapping a
// path component afterwards. Symlinks that a non-root user created towards
// something they do not own are refused (see resolveChecked).
func PinDir(dir string) (*os.Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dir, err)
	}

	real, err := ResolveChecked(abs)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(real)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", real, err)
	}

	// A component swapped between the resolve and the open leaves the handle
	// on a different directory than the path now names.
	again, err := filepath.EvalSymlinks(real)
	if err == nil && again == real {
		var rootInfo, pathInfo os.FileInfo

		if rootInfo, err = root.Stat("."); err == nil {
			if pathInfo, err = os.Lstat(real); err == nil && os.SameFile(rootInfo, pathInfo) {
				return root, nil
			}
		}
	}

	root.Close()

	return nil, fmt.Errorf("%w: %s changed while it was opened", ErrUnsafePath, dir)
}

// OpenRegularIn opens name inside root and verifies on the handle, and against
// the directory entry, that it is a regular file and not a symlink.
func OpenRegularIn(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(name, openFlags, 0)
	if err != nil {
		return nil, nil, err
	}

	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", name, err)
	}

	if !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %s (%s)", ErrNotRegular, name, info.Mode().Type())
	}

	entry, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, entry) {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %s is a link or changed while it was opened", ErrUnsafePath, name)
	}

	return f, info, nil
}
