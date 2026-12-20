//go:build windows

package dbs

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isPlatformDisconnect covers the Winsock errors for a closed connection,
// which syscall.ECONNRESET does not match on Windows.
func isPlatformDisconnect(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAECONNABORTED)
}
