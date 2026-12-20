package util

import (
	"errors"
	"net"
)

// PeerUID is not available on Windows, where DBS clients are told apart by their certificate.
func PeerUID(net.Conn) (uint32, error) {
	return 0, errors.New("peer credentials are not supported on this system")
}
