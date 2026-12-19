package desktop

import (
	"context"
	"fmt"
	"net"
	"os/user"
	"strings"

	"github.com/Microsoft/go-winio"
)

// listen opens the alert pipe. Windows enforces who may connect through the
// pipe's ACL: SYSTEM and Administrators, plus the listed accounts, and nobody
// over the network.
func listen(path string, users []string) (net.Listener, func(net.Conn) bool, error) {
	var sddl strings.Builder

	sddl.WriteString("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)")

	for _, name := range users {
		u, err := user.Lookup(name)
		if err != nil {
			return nil, nil, fmt.Errorf("desktop user %q: %w", name, err)
		}

		sddl.WriteString("(A;;GRGW;;;" + u.Uid + ")")
	}

	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sddl.String()})
	if err != nil {
		return nil, nil, fmt.Errorf("listen on %s: %w", path, err)
	}

	return ln, func(net.Conn) bool { return true }, nil
}

// Dial connects to the alert pipe at path.
func Dial(ctx context.Context, path string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, path)
}
