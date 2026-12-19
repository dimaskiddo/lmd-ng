package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

func plistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(home, "Library", "LaunchAgents", agentLabel+".plist"), nil
}

// Enable makes the agent start at the user's next login. It returns the file written.
func Enable(exe string, args []string) (string, error) {
	path, err := plistPath()
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}

	return path, util.WriteFileAtomic(path, []byte(launchAgentPlist(exe, args)), 0o644)
}

// Disable stops the agent from starting at login. It returns the file removed.
func Disable() (string, error) {
	path, err := plistPath()
	if err != nil {
		return "", err
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove %s: %w", path, err)
	}

	return path, nil
}
