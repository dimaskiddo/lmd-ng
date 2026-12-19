//go:build !windows

package util

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxSymlinkHops = 255

// ResolveChecked is filepath.EvalSymlinks for an absolute path, except that a
// symlink owned by a non-root user must point at something that user owns.
// Without that, a user who swaps one of their folders for a link to /etc
// makes a root daemon act on files they could never touch.
func ResolveChecked(path string) (string, error) {
	parts := strings.Split(filepath.Clean(path), string(filepath.Separator))
	resolved := string(filepath.Separator)

	for links := 0; len(parts) > 0; {
		comp := parts[0]
		parts = parts[1:]

		switch comp {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}

		next := filepath.Join(resolved, comp)

		info, err := os.Lstat(next)
		if err != nil {
			return "", err
		}

		if info.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}

		if links++; links > maxSymlinkHops {
			return "", fmt.Errorf("%w: %s", ErrSymlinkDepthExceeded, path)
		}

		if err := checkLinkOwner(next, info); err != nil {
			return "", err
		}

		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}

		if filepath.IsAbs(target) {
			resolved = string(filepath.Separator)
		}

		parts = append(strings.Split(target, string(filepath.Separator)), parts...)
	}

	return resolved, nil
}

func checkLinkOwner(link string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}

	target, err := os.Stat(link)
	if err != nil {
		return err
	}

	if ts, ok := target.Sys().(*syscall.Stat_t); !ok || ts.Uid != st.Uid {
		return fmt.Errorf("%w: link %s is owned by uid %d but points at something it does not own", ErrUnsafePath, link, st.Uid)
	}

	return nil
}
