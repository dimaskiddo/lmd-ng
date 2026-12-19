package desktop

import (
	"context"
	"fmt"
	"net"
	"os/user"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// listen opens the alert pipe. Windows enforces who may connect through the
// pipe's ACL: SYSTEM and Administrators, plus the listed accounts, and nobody
// over the network. A listed account may only read: write access to a pipe
// includes creating more instances of it, which would let that account serve
// fake alerts to the others.
func listen(path string, users []string) (net.Listener, func(net.Conn) bool, error) {
	var sddl strings.Builder

	sddl.WriteString("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)")

	for _, name := range users {
		u, err := user.Lookup(name)
		if err != nil {
			log.Warn("Desktop alert user not found, skipping it", "user", name, "error", err)
			continue
		}

		sddl.WriteString("(A;;GR;;;" + u.Uid + ")")
	}

	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sddl.String()})
	if err != nil {
		return nil, nil, fmt.Errorf("listen on %s: %w", path, err)
	}

	return ln, func(net.Conn) bool { return true }, nil
}

// Dial connects to the alert pipe at path.
func Dial(ctx context.Context, path string) (net.Conn, error) {
	return winio.DialPipeAccess(ctx, path, windows.GENERIC_READ)
}
