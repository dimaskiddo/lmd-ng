package protocol

import (
	"bytes"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func certConfig(dir string) *config.Config {
	cfg := &config.Config{}
	cfg.App.BasePath = dir
	cfg.Server.TLS.AutoCert = true
	cfg.Server.TLS.CertsDir = filepath.Join(dir, "certs")
	return cfg
}

func read(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func TestEnsureCertsGeneratesAllFiles(t *testing.T) {
	cfg := certConfig(t.TempDir())
	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	dir := cfg.Server.TLS.CertsDir
	for _, f := range []string{caCertFile, caKeyFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s missing: %v", f, err)
		}
	}

	if runtime.GOOS != "windows" {
		for _, f := range []string{caKeyFile, serverKeyFile, clientKeyFile} {
			if info, _ := os.Stat(filepath.Join(dir, f)); info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %v, want 0600", f, info.Mode().Perm())
			}
		}
	}
}

func TestEnsureCertsKeepsCAWhenLeafMissing(t *testing.T) {
	cfg := certConfig(t.TempDir())
	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	dir := cfg.Server.TLS.CertsDir
	caBefore := read(t, filepath.Join(dir, caCertFile))
	cliBefore := read(t, filepath.Join(dir, clientCertFile))

	os.Remove(filepath.Join(dir, serverCertFile))

	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(caBefore, read(t, filepath.Join(dir, caCertFile))) {
		t.Fatal("CA was regenerated: running clients would stop trusting the server")
	}
	if !bytes.Equal(cliBefore, read(t, filepath.Join(dir, clientCertFile))) {
		t.Fatal("an intact client certificate must be kept")
	}
	if _, err := os.Stat(filepath.Join(dir, serverCertFile)); err != nil {
		t.Fatal("missing server certificate was not regenerated")
	}
}

func TestEnsureCertsTightensKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}

	cfg := certConfig(t.TempDir())
	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	key := filepath.Join(cfg.Server.TLS.CertsDir, serverKeyFile)
	os.Chmod(key, 0o644)

	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	if info, _ := os.Stat(key); info.Mode().Perm() != 0o600 {
		t.Fatalf("existing key mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestEnsureCertsRejectsCorruptCA(t *testing.T) {
	cfg := certConfig(t.TempDir())
	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	// A leaf must be missing for the CA to be needed (it signs the replacement).
	os.Remove(filepath.Join(cfg.Server.TLS.CertsDir, clientCertFile))
	os.WriteFile(filepath.Join(cfg.Server.TLS.CertsDir, caCertFile), []byte("garbage"), 0o644)

	if err := EnsureCerts(cfg); err == nil {
		t.Fatal("a corrupt CA must be reported, not silently replaced")
	}
}

func handshake(t *testing.T, cfg *config.Config) error {
	t.Helper()

	cert, key, ca := ServerCertPaths(cfg)
	srvTLS, err := NewServerTLSConfig(cert, key, ca)
	if err != nil {
		return err
	}

	cCert, cKey, cCA := ClientCertPaths(cfg)
	cliTLS, err := NewClientTLSConfig(cCert, cKey, cCA, cfg.Server.TLS.ServerName)
	if err != nil {
		return err
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	deadline := time.Now().Add(5 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)

	srvErr := make(chan error, 1)
	go func() {
		s := tls.Server(a, srvTLS)
		err := s.Handshake()
		if err == nil {
			s.Write([]byte("ok"))
		}
		srvErr <- err
	}()

	c := tls.Client(b, cliTLS)
	if err := c.Handshake(); err != nil {
		return err
	}

	buf := make([]byte, 2)
	c.Read(buf)

	return <-srvErr
}

func TestGeneratedCertsCompleteMutualTLSHandshake(t *testing.T) {
	cfg := certConfig(t.TempDir())
	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	if err := handshake(t, cfg); err != nil {
		t.Fatalf("mTLS handshake with generated certs: %v", err)
	}
}

func TestCustomCertsNeedClientPairAndAreUsed(t *testing.T) {
	// Generate a valid set, then point a custom-cert config at it.
	gen := certConfig(t.TempDir())
	if err := EnsureCerts(gen); err != nil {
		t.Fatal(err)
	}
	dir := gen.Server.TLS.CertsDir

	cfg := certConfig(t.TempDir())
	cfg.Server.TLS.AutoCert = false
	cfg.Server.TLS.CertFile = filepath.Join(dir, serverCertFile)
	cfg.Server.TLS.KeyFile = filepath.Join(dir, serverKeyFile)
	cfg.Server.TLS.CAFile = filepath.Join(dir, caCertFile)

	if err := EnsureCerts(cfg); err == nil {
		t.Fatal("custom mode must require the client certificate pair too, or every client fails at runtime")
	}

	cfg.Server.TLS.ClientCertFile = filepath.Join(dir, clientCertFile)
	cfg.Server.TLS.ClientKeyFile = filepath.Join(dir, clientKeyFile)

	if err := EnsureCerts(cfg); err != nil {
		t.Fatalf("complete custom config rejected: %v", err)
	}

	if err := handshake(t, cfg); err != nil {
		t.Fatalf("handshake with custom certs: %v", err)
	}
}

func TestClientServerNameIsConfigurable(t *testing.T) {
	cfg := certConfig(t.TempDir())
	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	cfg.Server.TLS.ServerName = "not-the-server"
	if err := handshake(t, cfg); err == nil {
		t.Fatal("handshake must fail when the expected server name is not in the certificate")
	}
}

func TestIssuedClientCertCompletesAHandshakeWithTheServer(t *testing.T) {
	dir := t.TempDir()
	cfg := certConfig(dir)

	if err := EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "issued")

	files, err := IssueClientCert(cfg, "web01", out, false)
	if err != nil || len(files) != 3 {
		t.Fatalf("IssueClientCert = %v, %v", files, err)
	}

	if _, err := IssueClientCert(cfg, "web01", out, false); err == nil {
		t.Error("issuing over existing files must need --force")
	}

	if _, err := IssueClientCert(cfg, "web01", out, true); err != nil {
		t.Errorf("forced re-issue failed: %v", err)
	}

	if _, err := IssueClientCert(cfg, "../evil", out, false); err == nil {
		t.Error("a name with a path separator must be refused")
	}

	certFile, keyFile, caFile := ServerCertPaths(cfg)

	serverCfg, err := NewServerTLSConfig(certFile, keyFile, caFile)
	if err != nil {
		t.Fatal(err)
	}

	clientCfg, err := NewClientTLSConfig(files[1], files[2], files[0], "")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()

		done <- conn.(*tls.Conn).Handshake()
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("handshake with the issued certificate failed: %v", err)
	}
	conn.Close()

	if err := <-done; err != nil {
		t.Errorf("server side handshake: %v", err)
	}
}

func TestRemoteHostNeverGeneratesCertificates(t *testing.T) {
	dir := t.TempDir()
	cfg := certConfig(dir)
	cfg.Server.RemoteAddress = "10.0.0.5:7890"

	err := EnsureCerts(cfg)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("cert issue")) {
		t.Fatalf("EnsureCerts = %v, want an error naming 'cert issue'", err)
	}

	if _, statErr := os.Stat(cfg.Server.TLS.CertsDir); statErr == nil {
		entries, _ := os.ReadDir(cfg.Server.TLS.CertsDir)
		if len(entries) > 0 {
			t.Errorf("remote host generated %d files in %s", len(entries), cfg.Server.TLS.CertsDir)
		}
	}

	if _, err := IssueClientCert(cfg, "x", filepath.Join(dir, "o"), false); err == nil {
		t.Error("a remote host has no CA to issue from")
	}
}
