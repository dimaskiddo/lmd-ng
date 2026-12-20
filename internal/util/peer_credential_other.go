//go:build unix && !linux && !darwin

package util

import "errors"

// peerUIDOf has no implementation here, so a caller must treat every peer as unknown.
func peerUIDOf(int) (uint32, error) {
	return 0, errors.New("peer credentials are not supported on this system")
}
