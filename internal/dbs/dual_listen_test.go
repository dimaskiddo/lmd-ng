//go:build unix

package dbs

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

// startBoth runs a server that listens on its unix socket and on TCP, and
// returns its configuration, the server and the TCP address it got.
func startBoth(t *testing.T) (*config.Config, *Server, string) {
	t.Helper()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf("app:\n  base_path: %s\nserver:\n  network: both\n  socket_path: %s\n  address: 127.0.0.1:0\n  tls:\n    certs_dir: %s\nscanner:\n  concurrency_limit: 2\n  max_filesize: 1M\n",
		dir, filepath.Join(dir, "s.sock"), filepath.Join(dir, "certs"))

	if err := os.WriteFile(cfgFile, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := config.NewConfigManager(cfgFile)
	if err != nil {
		t.Fatal(err)
	}

	cfg := m.GetConfig()
	if err := protocol.EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(cfg, []scanner.SignatureEngine{&contentEngine{}})
	if err != nil {
		t.Fatal(err)
	}

	if len(srv.listeners) != 2 {
		t.Fatalf("listeners = %d, want 2", len(srv.listeners))
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	return cfg, srv, srv.listeners[1].Addr().String()
}

func TestBothListenersServeScans(t *testing.T) {
	cfg, _, addr := startBoth(t)

	overSocket, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if !overSocket.pathScan.Load() {
		t.Error("the local client should use the unix socket and path scans")
	}

	tcpCfg := *cfg
	tcpCfg.Server.Network, tcpCfg.Server.Address = "tcp", addr

	overTCP, err := NewClient(&tcpCfg)
	if err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]*Client{"unix socket": overSocket, "tcp": overTCP} {
		res, err := c.ScanFile(context.Background(), writeFile(t, "this is EVIL"))
		if err != nil || len(res) != 1 {
			t.Errorf("%s: results %v, err %v, want one detection", name, res, err)
		}
	}
}

func TestIssuedCertificateScansButCannotReload(t *testing.T) {
	cfg, _, addr := startBoth(t)

	hookDir := filepath.Join(t.TempDir(), "hook")
	if _, err := protocol.IssueClientCert(cfg, "hook", hookDir, false); err != nil {
		t.Fatal(err)
	}

	hookCfg := *cfg
	hookCfg.Server.RemoteAddress = addr
	hookCfg.Server.TLS.CertsDir = hookDir

	hook, err := NewClient(&hookCfg)
	if err != nil {
		t.Fatal(err)
	}

	if hook.pathScan.Load() {
		t.Error("a remote client must not ask for path scans")
	}

	res, err := hook.ScanFile(context.Background(), writeFile(t, "this is EVIL"))
	if err != nil || len(res) != 1 {
		t.Fatalf("hook scan: results %v, err %v, want one detection", res, err)
	}

	if err := hook.SendReloadAllowlist(context.Background()); err == nil || !strings.Contains(err.Error(), "reload is only accepted") {
		t.Errorf("hook reload: err = %v, want a refusal", err)
	}

	ownCfg := *cfg
	ownCfg.Server.Network, ownCfg.Server.Address = "tcp", addr

	own, err := NewClient(&ownCfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := own.SendReloadAllowlist(context.Background()); err != nil {
		t.Errorf("the host's own client over loopback TCP: reload err = %v", err)
	}
}

func TestRevokedCertificateIsRefusedAtOnceAndOnAnOpenConnection(t *testing.T) {
	cfg, _, addr := startBoth(t)

	hookDir := filepath.Join(t.TempDir(), "hook")
	if _, err := protocol.IssueClientCert(cfg, "hook", hookDir, false); err != nil {
		t.Fatal(err)
	}

	tlsCfg, err := protocol.NewClientTLSConfig(filepath.Join(hookDir, "client.crt"), filepath.Join(hookDir, "client.key"), filepath.Join(hookDir, "ca.crt"), "")
	if err != nil {
		t.Fatal(err)
	}

	ping := func(conn *tls.Conn) (byte, string, error) {
		conn.SetDeadline(time.Now().Add(5 * time.Second))

		if err := protocol.WriteFrame(conn, protocol.MsgPing, nil); err != nil {
			return 0, "", err
		}

		msgType, payload, err := protocol.ReadFrame(conn)

		return msgType, string(payload), err
	}

	open, err := tls.Dial("tcp", addr, tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	if msgType, _, err := ping(open); err != nil || msgType != protocol.MsgPong {
		t.Fatalf("before the revoke: type %#x, err %v, want a pong", msgType, err)
	}

	if _, err := protocol.RevokeClientCert(cfg, "hook"); err != nil {
		t.Fatal(err)
	}

	// The list is looked at once a second.
	time.Sleep(1200 * time.Millisecond)

	if msgType, text, err := ping(open); err != nil || msgType != protocol.MsgError || text != revokedMessage {
		t.Errorf("open connection after the revoke: type %#x, %q, err %v, want %q", msgType, text, err, revokedMessage)
	}

	fresh, err := tls.Dial("tcp", addr, tlsCfg)
	if err == nil {
		defer fresh.Close()

		if msgType, _, err := ping(fresh); err == nil && msgType == protocol.MsgPong {
			t.Error("a new connection with a revoked certificate was served")
		}
	}
}

// hookClient is a client of the server at addr that holds an issued certificate
// and an allowlist of its own with many files in it.
func hookClient(t *testing.T, cfg *config.Config, addr string) *Client {
	t.Helper()

	hookDir := filepath.Join(t.TempDir(), "hook")
	if _, err := protocol.IssueClientCert(cfg, "hook", hookDir, false); err != nil {
		t.Fatal(err)
	}

	hookCfg := *cfg
	hookCfg.Server.RemoteAddress = addr
	hookCfg.Server.TLS.CertsDir = hookDir
	hookCfg.App.BasePath = t.TempDir()

	data := &allowlist.Data{}
	for i := 0; i < 30000; i++ {
		data.Files = append(data.Files, allowlist.FileEntry{SHA256: fmt.Sprintf("%064x", i), Size: 1})
	}

	if err := data.Save(allowlist.Path(&hookCfg)); err != nil {
		t.Fatal(err)
	}

	c, err := NewClient(&hookCfg)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

func TestBusyServerLeavesTheClientScanningAndTheConnectionUnpooled(t *testing.T) {
	cfg, srv, addr := startBoth(t)
	hook := hookClient(t, cfg, addr)

	srv.pendingBytes.Store(maxPendingAllowlist)

	res, err := hook.ScanFile(context.Background(), writeFile(t, "this is EVIL"))
	if err != nil || len(res) != 1 {
		t.Fatalf("busy server: results %v, err %v, want one detection", res, err)
	}

	if n := len(hook.pool); n != 0 {
		t.Errorf("a connection without the allowlist was pooled (%d)", n)
	}

	srv.pendingBytes.Store(0)

	if _, err := hook.ScanFile(context.Background(), writeFile(t, "this is EVIL")); err != nil {
		t.Fatal(err)
	}

	if n := len(hook.pool); n != 1 {
		t.Errorf("pool = %d after the server had room again, want 1", n)
	}

	if got := len(srv.matchers.byKey); got != 1 {
		t.Errorf("server holds %d client lists, want 1", got)
	}
}
