//go:build !windows

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ReplaceBinary replaces the executable at exePath with the file at newBinaryPath.
// On Linux and macOS, this uses os.Rename for an atomic inode swap: the old inode
// stays valid for any process still holding it, while new invocations pick up the
// new inode. The old binary is kept at exePath+".old"; if any step fails it is
// moved back, so a failed upgrade never leaves the host without a binary.
//
// The services parameter is ignored on Unix: services are managed by the CLI
// layer using the service package.
func ReplaceBinary(exePath, newBinaryPath string, services []string) error {
	backupPath := exePath + ".old"

	if err := os.Rename(exePath, backupPath); err != nil {
		return fmt.Errorf("failed to backup old binary to %s: %w", backupPath, err)
	}

	if err := installBinary(exePath, newBinaryPath); err != nil {
		os.Remove(exePath)

		if restoreErr := os.Rename(backupPath, exePath); restoreErr != nil {
			return fmt.Errorf("%w (and failed to restore the old binary from %s: %v)", err, backupPath, restoreErr)
		}

		return err
	}

	return nil
}

// installBinary puts newBinaryPath at exePath with mode 0755, copying through
// a staging file when the two are on different filesystems.
func installBinary(exePath, newBinaryPath string) error {
	if err := os.Rename(newBinaryPath, exePath); err != nil {
		if !isCrossDeviceLink(err) {
			return fmt.Errorf("failed to move new binary to %s: %w", exePath, err)
		}

		staged := exePath + ".new"
		if err := copyFile(newBinaryPath, staged); err != nil {
			os.Remove(staged)
			return fmt.Errorf("failed to copy binary to %s: %w", staged, err)
		}

		if err := os.Rename(staged, exePath); err != nil {
			os.Remove(staged)
			return fmt.Errorf("failed to move staged binary to %s: %w", exePath, err)
		}
	}

	if err := os.Chmod(exePath, 0o755); err != nil {
		return fmt.Errorf("failed to chmod 0755 %s: %w", exePath, err)
	}

	return nil
}

// isCrossDeviceLink checks if an error is EXDEV (cross-device link).
func isCrossDeviceLink(err error) bool {
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return errors.Is(linkErr.Err, syscall.EXDEV)
	}
	return false
}
