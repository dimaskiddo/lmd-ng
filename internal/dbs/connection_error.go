package dbs

import (
	"errors"
	"io"
	"net"
	"syscall"
)

// isDisconnect reports whether err means the peer closed the connection.
func isDisconnect(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || isPlatformDisconnect(err)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isConnFatal reports whether err means the connection is unusable and the
// request may be retried on a fresh one. Timeouts are not retried.
func isConnFatal(err error) bool {
	if err == nil || isTimeout(err) {
		return false
	}

	var ne net.Error
	return isDisconnect(err) || errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &ne)
}
