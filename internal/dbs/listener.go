package dbs

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
)

// revokedMessage is what a client is told when its certificate was revoked.
const revokedMessage = "this client's certificate was revoked"

// newListeners opens the sockets the configuration asks for, all behind the same
// TLS configuration: both transports are always encrypted. When the second one
// cannot be opened the first is closed again. A client whose certificate was
// revoked is refused at the handshake.
func newListeners(cfg *config.Config, revoked *protocol.Revocations) ([]net.Listener, error) {
	certFile, keyFile, caFile := protocol.ServerCertPaths(cfg)

	tlsConfig, err := protocol.NewServerTLSConfig(certFile, keyFile, caFile)
	if err != nil {
		return nil, fmt.Errorf("failed to create server TLS config: %w", err)
	}

	tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) > 0 && revoked.Revoked(cs.PeerCertificates[0]) {
			return errors.New(revokedMessage)
		}

		return nil
	}

	unixPath, tcpAddr := cfg.Server.Listeners()

	var lns []net.Listener

	if unixPath != "" {
		ln, err := newUnixListener(unixPath, cfg.Server.SocketGroup, cfg.Server.SocketBacklog, tlsConfig)
		if err != nil {
			return nil, err
		}

		lns = append(lns, ln)
	}

	if tcpAddr != "" {
		ln, err := newTCPListener(tcpAddr, cfg.Server.SocketBacklog, tlsConfig)
		if err != nil {
			for _, open := range lns {
				open.Close()
			}

			return nil, err
		}

		lns = append(lns, ln)
	}

	return lns, nil
}

// newTCPListener creates a TLS-wrapped TCP listener.
func newTCPListener(address string, backlog int, tlsConfig *tls.Config) (net.Listener, error) {
	rawLn, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on TCP %s: %w", address, err)
	}

	applyBacklog(rawLn, backlog)

	log.Info("DBS server listening on TCP", "address", address, "backlog", backlog)
	return tls.NewListener(rawLn, tlsConfig), nil
}

// newUnixListener creates a TLS-wrapped Unix domain socket listener, readable
// by root only or, with a group, by that group too. It cleans up any stale
// socket file from a previous run before binding.
func newUnixListener(socketPath, group string, backlog int, tlsConfig *tls.Config) (net.Listener, error) {
	gid := -1

	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return nil, fmt.Errorf("socket_group %q: %w", group, err)
		}

		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return nil, fmt.Errorf("socket_group %q has no numeric id on this system: %w", group, err)
		}
	}

	if info, err := os.Lstat(socketPath); err == nil {
		// A mistyped socket_path must never delete a regular file.
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("socket path %s exists and is not a socket", socketPath)
		}

		if testConn, dialErr := net.Dial("unix", socketPath); dialErr == nil {
			testConn.Close()
			return nil, fmt.Errorf("another DBS instance appears to be running on socket %s", socketPath)
		}

		log.Debug("Removing stale Unix socket", "path", socketPath)
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("failed to remove stale socket %s: %w", socketPath, err)
		}
	}

	rawLn, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on Unix socket %s: %w", socketPath, err)
	}

	mode := os.FileMode(0o600)

	if gid >= 0 {
		mode = 0o660

		if err := os.Chown(socketPath, -1, gid); err != nil {
			rawLn.Close()
			return nil, fmt.Errorf("failed to give socket %s to group %s: %w", socketPath, group, err)
		}
	}

	if err := os.Chmod(socketPath, mode); err != nil {
		rawLn.Close()
		return nil, fmt.Errorf("failed to set permissions on socket %s: %w", socketPath, err)
	}

	applyBacklog(rawLn, backlog)

	log.Info("DBS server listening on Unix socket", "path", socketPath, "group", group, "backlog", backlog)
	return tls.NewListener(rawLn, tlsConfig), nil
}

// applyBacklog re-issues listen(2) on the bound socket. It cannot run in
// ListenConfig.Control: that hook fires before bind, and listen on an unbound
// TCP socket auto-binds a random port, making Go's own bind fail.
func applyBacklog(ln net.Listener, backlog int) {
	sc, ok := ln.(syscall.Conn)
	if !ok {
		return
	}

	rc, err := sc.SyscallConn()
	if err != nil {
		log.Debug("Failed to access listener socket for backlog", "error", err)
		return
	}

	var setErr error
	if err := rc.Control(func(fd uintptr) { setErr = setBacklog(fd, backlog) }); err != nil {
		setErr = err
	}

	if setErr != nil {
		log.Debug("Failed to set socket backlog", "backlog", backlog, "error", setErr)
	}
}
