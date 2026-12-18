//go:build windows

package quarantine

import (
	"os"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// captureOwnership is a no-op on Windows. Windows uses ACLs rather than
// POSIX UID/GID, so ownership capture is not supported.
func captureOwnership(info os.FileInfo) (uid, gid uint32, username, groupName string) {
	return 0, 0, "", ""
}

// applyFileAttrs restores mode and mtime; ownership is not applicable.
func applyFileAttrs(f *os.File, m *Metadata) {
	mode := os.FileMode(m.FileMode)
	if mode == 0 {
		mode = 0o644
	}

	if err := f.Chmod(mode); err != nil {
		log.Warn("Failed to restore file mode", "mode", mode, "error", err)
	}

	if !m.ModTime.IsZero() {
		if err := os.Chtimes(f.Name(), time.Now(), m.ModTime); err != nil {
			log.Warn("Failed to restore file modification time", "error", err)
		}
	}
}
