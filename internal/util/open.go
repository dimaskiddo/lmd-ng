package util

import (
	"errors"
	"fmt"
	"os"
)

// ErrNotRegular is returned when a path does not resolve to a regular file.
var ErrNotRegular = errors.New("not a regular file")

// OpenRegular opens path (following symlinks) and verifies on the open handle
// that it is a regular file, so a swap between stat and open cannot hand the
// caller a FIFO or device.
func OpenRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, openFlags, 0)
	if err != nil {
		return nil, nil, err
	}

	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", path, err)
	}

	if !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %s (%s)", ErrNotRegular, path, info.Mode().Type())
	}

	return f, info, nil
}

// OpenScanTarget resolves symlinks within maxSymlinkDepth, then opens the
// target with OpenRegular. The resolved path is returned for reporting.
func OpenScanTarget(path string, maxSymlinkDepth int) (*os.File, os.FileInfo, string, error) {
	resolved, err := ResolveSymlink(path, maxSymlinkDepth)
	if err != nil {
		return nil, nil, "", err
	}

	f, info, err := OpenRegular(resolved)
	if err != nil {
		return nil, nil, "", err
	}

	return f, info, resolved, nil
}

// IsSkippable reports whether err from OpenScanTarget only means the file
// cannot be scanned (vanished, unreadable, not regular, symlink loop).
func IsSkippable(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, ErrNotRegular) ||
		errors.Is(err, ErrSymlinkDepthExceeded)
}
