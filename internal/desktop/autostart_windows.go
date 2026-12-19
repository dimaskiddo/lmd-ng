package desktop

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

// Enable makes the agent start at the user's next login, through the current
// user's Run key. It returns where the entry was written.
func Enable(exe string, args []string) (string, error) {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()

	return `HKCU\` + runKey + `\` + runValue, k.SetStringValue(runValue, windows.ComposeCommandLine(append([]string{exe}, args...)))
}

// Disable stops the agent from starting at login.
func Disable() (string, error) {
	where := `HKCU\` + runKey + `\` + runValue

	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return where, nil
	}
	defer k.Close()

	if err := k.DeleteValue(runValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return "", err
	}

	return where, nil
}
