//go:build unix

package desktop

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// listen opens the alert socket. Its mode is 0666 so any user's agent can
// connect; who may actually receive alerts is decided by the peer's uid.
func listen(path string, users []string) (net.Listener, func(net.Conn) bool, error) {
	if info, err := os.Lstat(path); err == nil {
		// A mistyped socket_path must never delete a regular file.
		if info.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("%s exists and is not a socket", path)
		}

		if c, dialErr := net.Dial("unix", path); dialErr == nil {
			c.Close()
			return nil, nil, fmt.Errorf("another process is already listening on %s", path)
		}

		if err := os.Remove(path); err != nil {
			return nil, nil, fmt.Errorf("remove stale socket %s: %w", path, err)
		}
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, fmt.Errorf("listen on %s: %w", path, err)
	}

	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, nil, fmt.Errorf("set permissions on %s: %w", path, err)
	}

	return ln, uidAuthorizer(users, util.PeerUID), nil
}

// uidAuthorizer admits root and the listed accounts. Names are resolved once:
// a lookup per connection lets anyone who can connect make the daemon query
// the user database in a loop. A reload re-resolves them.
func uidAuthorizer(users []string, peer func(net.Conn) (uint32, error)) func(net.Conn) bool {
	allowed := map[uint32]bool{0: true}

	for _, name := range users {
		u, err := user.Lookup(name)
		if err != nil {
			log.Warn("Desktop alert user not found, skipping it", "user", name, "error", err)
			continue
		}

		if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			allowed[uint32(id)] = true
		}
	}

	return func(c net.Conn) bool {
		uid, err := peer(c)

		return err == nil && allowed[uid]
	}
}
