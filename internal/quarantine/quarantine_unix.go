//go:build !windows

package quarantine

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// captureOwnership extracts the UID and GID from the file's os.FileInfo and
// attempts to resolve them to human-readable username and group name strings.
// On non-Unix systems this function is not compiled (see quarantine_windows.go).
func captureOwnership(info os.FileInfo) (uid, gid uint32, username, groupName string) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, "", ""
	}

	uid = stat.Uid
	gid = stat.Gid

	// Resolve UID to username — best effort; ignore lookup errors.
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		username = u.Username
	}

	// Resolve GID to group name — best effort; ignore lookup errors.
	if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
		groupName = g.Name
	}

	return uid, gid, username, groupName
}

// applyFileAttrs restores ownership, mode and mtime through the open handle,
// so a path swapped after creation cannot redirect them. Ownership needs root
// (or CAP_CHOWN), so failures are warnings.
func applyFileAttrs(f *os.File, m *Metadata) {
	if m.UID != 0 || m.GID != 0 {
		if err := f.Chown(int(m.UID), int(m.GID)); err != nil {
			log.Warn("Failed to restore file ownership (requires root) — skipping",
				"uid", m.UID, "gid", m.GID, "error", err)
		}
	}

	// Chmod follows Chown: changing the owner can clear setuid/setgid bits.
	mode := os.FileMode(m.FileMode)
	if mode == 0 {
		mode = 0o644
	}

	if err := f.Chmod(mode); err != nil {
		log.Warn("Failed to restore file mode", "mode", mode, "error", err)
	}

	if !m.ModTime.IsZero() {
		now := syscall.NsecToTimeval(time.Now().UnixNano())
		mtime := syscall.NsecToTimeval(m.ModTime.UnixNano())

		if err := syscall.Futimes(int(f.Fd()), []syscall.Timeval{now, mtime}); err != nil {
			log.Warn("Failed to restore file modification time", "error", err)
		}
	}
}
