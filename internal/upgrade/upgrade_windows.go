//go:build windows

package upgrade

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// batchQuote makes s safe inside a double-quoted cmd.exe argument. Windows
// paths cannot contain a double quote, but % would still expand.
func batchQuote(s string) string {
	return `"` + strings.ReplaceAll(s, "%", "%%") + `"`
}

// ReplaceBinary handles the Windows case where the running .exe is locked by
// the OS loader. It stages the new binary and uses a detached batch trampoline
// to swap it over once this process has exited, then start the listed
// services. The caller must not start the services itself: they would lock the
// executable before the swap.
func ReplaceBinary(exePath, newBinaryPath string, services []string) error {
	newTarget := exePath + ".new"
	batPath := filepath.Join(filepath.Dir(exePath), "upgrade-finalize.bat")

	if err := copyFile(newBinaryPath, newTarget); err != nil {
		return fmt.Errorf("failed to copy new binary to %s: %w", newTarget, err)
	}

	// Absolute paths: the batch file does not run in the executable's directory.
	// The move is retried because the old process may take a moment to exit;
	// the services start either way, so a failed swap still leaves the old
	// version running. Single-line ifs keep %tries% evaluated per line.
	var bat strings.Builder
	bat.WriteString("@echo off\r\n")
	bat.WriteString("set /a tries=0\r\n")
	bat.WriteString(":retry\r\n")
	bat.WriteString("timeout /t 2 /nobreak >nul\r\n")
	fmt.Fprintf(&bat, "move /Y %s %s >nul 2>&1\r\n", batchQuote(newTarget), batchQuote(exePath))
	bat.WriteString("if not errorlevel 1 goto swapped\r\n")
	bat.WriteString("set /a tries+=1\r\n")
	bat.WriteString("if %tries% lss 15 goto retry\r\n")
	bat.WriteString(":swapped\r\n")

	for _, svc := range services {
		fmt.Fprintf(&bat, "sc start %s\r\n", svc)
	}

	fmt.Fprintf(&bat, "del %s\r\n", batchQuote(batPath))

	if err := os.WriteFile(batPath, []byte(bat.String()), 0o755); err != nil {
		os.Remove(newTarget)
		return fmt.Errorf("failed to write batch trampoline: %w", err)
	}

	batCmd := exec.Command("cmd", "/c", "start", "", batPath)
	batCmd.Dir = filepath.Dir(exePath)
	batCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}

	if err := batCmd.Start(); err != nil {
		os.Remove(batPath)
		os.Remove(newTarget)
		return fmt.Errorf("failed to start batch trampoline: %w", err)
	}

	_ = batCmd.Process.Release()

	return nil
}
