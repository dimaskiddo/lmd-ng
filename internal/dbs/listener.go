package dbs

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"syscall"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
)

// newListener creates a TLS-wrapped network listener based on the server
// configuration. Both Unix socket and TCP transports are always encrypted.
func newListener(cfg *config.Config) (net.Listener, error) {
	certFile, keyFile, caFile := protocol.ServerCertPaths(cfg)

	tlsConfig, err := protocol.NewServerTLSConfig(certFile, keyFile, caFile)
	if err != nil {
		return nil, fmt.Errorf("failed to create server TLS config: %w", err)
	}

	network, address := cfg.Server.Endpoint()
	if network == "tcp" {
		return newTCPListener(address, cfg.Server.SocketBacklog, tlsConfig)
	}

	return newUnixListener(address, cfg.Server.SocketBacklog, tlsConfig)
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

// newUnixListener creates a TLS-wrapped Unix domain socket listener.
// It cleans up any stale socket file from a previous run before binding.
func newUnixListener(socketPath string, backlog int, tlsConfig *tls.Config) (net.Listener, error) {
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

	if err := os.Chmod(socketPath, 0600); err != nil {
		rawLn.Close()
		return nil, fmt.Errorf("failed to set permissions on socket %s: %w", socketPath, err)
	}

	applyBacklog(rawLn, backlog)

	log.Info("DBS server listening on Unix socket", "path", socketPath, "backlog", backlog)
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
