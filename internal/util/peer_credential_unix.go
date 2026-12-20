//go:build unix

package util

import (
	"errors"
	"net"
)

// PeerUID returns the user id of the process at the other end of a unix socket,
// as the kernel reports it. The connection may be wrapped by TLS.
func PeerUID(conn net.Conn) (uint32, error) {
	if wrapped, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = wrapped.NetConn()
	}

	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}

	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		uid    uint32
		uidErr error
	)

	if err := raw.Control(func(fd uintptr) { uid, uidErr = peerUIDOf(int(fd)) }); err != nil {
		return 0, err
	}

	return uid, uidErr
}
