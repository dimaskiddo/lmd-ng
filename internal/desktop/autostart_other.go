//go:build !linux && !darwin && !windows

package desktop

import "errors"

// Enable is not available on this system.
func Enable(string, []string) (string, error) {
	return "", errors.New("autostart is not supported on this system")
}

// Disable is not available on this system.
func Disable() (string, error) { return "", errors.New("autostart is not supported on this system") }
