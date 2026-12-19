//go:build unix

package desktop

import (
	"context"
	"net"
)

// Dial connects to the alert socket at path.
func Dial(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer

	return d.DialContext(ctx, "unix", path)
}
