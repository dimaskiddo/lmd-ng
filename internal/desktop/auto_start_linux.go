package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

func entryPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}

		dir = filepath.Join(home, ".config")
	}

	return filepath.Join(dir, "autostart", entryName), nil
}

// Enable makes the agent start at the user's next login. It returns the file written.
func Enable(exe string, args []string) (string, error) {
	body, err := desktopEntry(exe, args)
	if err != nil {
		return "", err
	}

	path, err := entryPath()
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}

	return path, util.WriteFileAtomic(path, []byte(body), 0o644)
}

// Disable stops the agent from starting at login. It returns the file removed.
func Disable() (string, error) {
	path, err := entryPath()
	if err != nil {
		return "", err
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove %s: %w", path, err)
	}

	return path, nil
}
