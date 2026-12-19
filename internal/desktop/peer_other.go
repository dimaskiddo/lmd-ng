//go:build unix && !linux && !darwin

package desktop

import (
	"errors"
	"net"
)

// peerUID has no implementation here, so every connection is refused.
func peerUID(net.Conn) (uint32, error) {
	return 0, errors.New("peer credentials are not supported on this system")
}
