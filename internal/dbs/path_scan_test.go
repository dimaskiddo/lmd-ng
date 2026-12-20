package dbs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

// contentEngine flags any file containing "EVIL" and counts its scans.
func init() { scanner.CacheSettle = 0 }

type contentEngine struct{ scans atomic.Int64 }

func (e *contentEngine) Name() string { return "content" }
func (e *contentEngine) Scan(_ context.Context, r io.ReadSeeker, path string) ([]*scanner.ScanResult, error) {
	e.scans.Add(1)

	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	if bytes.Contains(data, []byte("EVIL")) {
		return []*scanner.ScanResult{{SignatureName: "Test.Evil", SignatureType: "MD5", FilePath: path, DetectionID: "md5.x"}}, nil
	}

	return nil, nil
}

// serveOn runs handleConnection on a connection of the given network.
func serveOn(t *testing.T, s *Server, network string) net.Conn {
	t.Helper()

	addr := "127.0.0.1:0"
	if network == "unix" {
		addr = filepath.Join(t.TempDir(), "s.sock")
	}

	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		if srv, err := ln.Accept(); err == nil {
			s.handleConnection(context.Background(), srv)
		}
	}()

	cli, err := net.Dial(network, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	cli.SetDeadline(time.Now().Add(5 * time.Second))

	return cli
}

func pathServer(e scanner.SignatureEngine) *Server {
	s := newTestServer(e)
	s.cfg.Server.AllowPathScan = true
	s.cache = scanner.NewResultCache(100)

	return s
}

func pathScan(t *testing.T, cli net.Conn, path string) (byte, []byte) {
	t.Helper()

	if err := protocol.WriteFrame(cli, protocol.MsgScanPathRequest, []byte(path)); err != nil {
		t.Fatal(err)
	}

	msgType, payload, err := protocol.ReadFrame(cli)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}

	return msgType, payload
}

func writeFile(t *testing.T, content string) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return p
}

func matched(t *testing.T, msgType byte, payload []byte) bool {
	t.Helper()

	if msgType != protocol.MsgScanResult {
		t.Fatalf("reply type %#x (%s), want a scan result", msgType, payload)
	}

	res, err := protocol.DecodeScanResult(payload)
	if err != nil {
		t.Fatal(err)
	}

	return res.Matched
}

func scanMatched(t *testing.T, cli net.Conn, path string) bool {
	t.Helper()

	msgType, payload := pathScan(t, cli, path)

	return matched(t, msgType, payload)
}

func TestPathScanOverUnixSocket(t *testing.T) {
	e := &contentEngine{}
	cli := serveOn(t, pathServer(e), "unix")

	if scanMatched(t, cli, writeFile(t, "all good")) {
		t.Error("clean file reported as a match")
	}
	if !scanMatched(t, cli, writeFile(t, "this is EVIL")) {
		t.Error("detection missed")
	}
}

func TestPathScanRefusedOverTCPAndConnectionStaysUsable(t *testing.T) {
	cli := serveOn(t, pathServer(&contentEngine{}), "tcp")

	msgType, payload := pathScan(t, cli, writeFile(t, "x"))
	if msgType != protocol.MsgError || !strings.Contains(string(payload), protocol.PathScanUnsupported) {
		t.Fatalf("reply %#x %q, want %q", msgType, payload, protocol.PathScanUnsupported)
	}

	protocol.WriteFrame(cli, protocol.MsgPing, nil)
	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgPong {
		t.Fatalf("connection unusable after the refusal: %#x %v", msgType, err)
	}
}

func TestPathScanRefusedWhenDisabled(t *testing.T) {
	s := pathServer(&contentEngine{})
	s.cfg.Server.AllowPathScan = false

	msgType, payload := pathScan(t, serveOn(t, s, "unix"), writeFile(t, "x"))
	if msgType != protocol.MsgError || !strings.Contains(string(payload), protocol.PathScanUnsupported) {
		t.Fatalf("reply %#x %q", msgType, payload)
	}
}

func TestPathScanRejectsRelativeAndUncleanPaths(t *testing.T) {
	for _, p := range []string{"relative/file", "/tmp/../etc/passwd", "/tmp//x"} {
		cli := serveOn(t, pathServer(&contentEngine{}), "unix")

		if msgType, _ := pathScan(t, cli, p); msgType != protocol.MsgError {
			t.Errorf("path %q accepted", p)
		}
	}
}

func TestPathScanReportsUnavailableAndSkipsNonRegular(t *testing.T) {
	cli := serveOn(t, pathServer(&contentEngine{}), "unix")

	msgType, payload := pathScan(t, cli, filepath.Join(t.TempDir(), "missing"))
	if msgType != protocol.MsgError || !strings.Contains(string(payload), protocol.PathUnavailable) {
		t.Fatalf("missing file: %#x %q", msgType, payload)
	}

	cli = serveOn(t, pathServer(&contentEngine{}), "unix")
	if scanMatched(t, cli, t.TempDir()) {
		t.Error("a directory must be skipped, not matched")
	}
}

func TestPathScanSkipsOversizedFiles(t *testing.T) {
	e := &contentEngine{}
	s := pathServer(e)
	s.gate = scanner.SizeGate{Max: 4}

	if scanMatched(t, serveOn(t, s, "unix"), writeFile(t, "EVIL but too big")) || e.scans.Load() != 0 {
		t.Error("an oversized file must be skipped without scanning")
	}
}

func TestPathScanCachesCleanVerdictsOnly(t *testing.T) {
	e := &contentEngine{}
	s := pathServer(e)

	clean := writeFile(t, "clean content")
	cli := serveOn(t, s, "unix")

	pathScan(t, cli, clean)
	pathScan(t, cli, clean)
	if got := e.scans.Load(); got != 1 {
		t.Fatalf("unchanged clean file scanned %d times, want 1", got)
	}

	time.Sleep(10 * time.Millisecond)
	os.WriteFile(clean, []byte("now EVIL"), 0o644)
	if !scanMatched(t, cli, clean) || e.scans.Load() != 2 {
		t.Fatal("a modified file must be scanned again and its detection reported")
	}

	before := e.scans.Load()
	scanMatched(t, cli, clean)
	if e.scans.Load() != before+1 {
		t.Error("a detection must never be served from the cache")
	}

	other := writeFile(t, "another clean one")
	pathScan(t, cli, other)
	n := e.scans.Load()
	s.generation.Add(1) // signature reload
	pathScan(t, cli, other)
	if e.scans.Load() != n+1 {
		t.Error("a signature reload must retire cached verdicts")
	}
}

// e2eConfig builds a complete config for a real server and client on a unix socket.
func e2eConfig(t *testing.T, serverPathScan bool) *config.Config {
	t.Helper()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf("app:\n  base_path: %s\nserver:\n  network: unix\n  socket_path: %s\n  allow_path_scan: %v\n  tls:\n    certs_dir: %s\nscanner:\n  concurrency_limit: 2\n  max_filesize: 1M\n",
		dir, filepath.Join(dir, "s.sock"), serverPathScan, filepath.Join(dir, "certs"))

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

	return cfg
}

func startE2E(t *testing.T, cfg *config.Config, e scanner.SignatureEngine) *Client {
	t.Helper()

	srv, err := NewServer(cfg, []scanner.SignatureEngine{e})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	// The client always asks; whether the server agrees is what the tests vary.
	clientCfg := *cfg
	clientCfg.Server.AllowPathScan = true

	cli, err := NewClient(&clientCfg)
	if err != nil {
		t.Fatal(err)
	}

	return cli
}

func TestClientScansByPathEndToEnd(t *testing.T) {
	e := &contentEngine{}
	cfg := e2eConfig(t, true)
	cli := startE2E(t, cfg, e)

	if !cli.pathScan.Load() {
		t.Fatal("client should try path scans on a unix socket")
	}

	res, err := cli.ScanFile(context.Background(), writeFile(t, "this is EVIL"))
	if err != nil || len(res) != 1 || res[0].SignatureName != "Test.Evil" {
		t.Fatalf("results %+v err %v", res, err)
	}

	if res, err := cli.ScanFile(context.Background(), writeFile(t, "fine")); err != nil || len(res) != 0 {
		t.Fatalf("clean file: %+v %v", res, err)
	}

	if !cli.pathScan.Load() {
		t.Error("path scanning was switched off although the server supports it")
	}
}

func TestClientFallsBackToStreamingWhenServerRefusesPathScans(t *testing.T) {
	e := &contentEngine{}
	cfg := e2eConfig(t, false) // the server refuses path scans
	cli := startE2E(t, cfg, e)

	if !cli.pathScan.Load() {
		t.Fatal("client should start by trying path scans")
	}

	res, err := cli.ScanFile(context.Background(), writeFile(t, "this is EVIL"))
	if err != nil || len(res) != 1 {
		t.Fatalf("fallback scan failed: %+v %v", res, err)
	}

	if cli.pathScan.Load() {
		t.Error("client keeps asking for path scans after the server refused")
	}
}

func TestClientSkipsOversizedAndMissingFilesWithoutError(t *testing.T) {
	cli := startE2E(t, e2eConfig(t, true), &contentEngine{})

	big := filepath.Join(t.TempDir(), "big")
	os.WriteFile(big, bytes.Repeat([]byte("a"), 2<<20), 0o644)

	if res, err := cli.ScanFile(context.Background(), big); err != nil || res != nil {
		t.Errorf("oversized: %+v %v", res, err)
	}

	if res, err := cli.ScanFile(context.Background(), filepath.Join(t.TempDir(), "gone")); err != nil || res != nil {
		t.Errorf("missing: %+v %v", res, err)
	}
}

func TestClientScansRelativeAndUncleanPaths(t *testing.T) {
	cli := startE2E(t, e2eConfig(t, true), &contentEngine{})

	path := writeFile(t, "this is EVIL")
	t.Chdir(filepath.Dir(path))

	for _, p := range []string{filepath.Base(path), "./" + filepath.Base(path), filepath.Dir(path) + "//" + filepath.Base(path)} {
		res, err := cli.ScanFile(context.Background(), p)
		if err != nil || len(res) != 1 {
			t.Errorf("%q: results %+v err %v", p, res, err)
		}
	}
}

// patternEngine has pattern signatures only.
type patternEngine struct{}

func (patternEngine) Name() string { return "pattern" }
func (patternEngine) Scan(context.Context, io.ReadSeeker, string) ([]*scanner.ScanResult, error) {
	return nil, nil
}

func (patternEngine) ScanHeuristics(ctx context.Context, r io.ReadSeeker, path string) ([]*scanner.ScanResult, error) {
	if scanner.InTrustedZone(ctx) {
		return nil, nil
	}

	data, _ := io.ReadAll(r)
	if bytes.Contains(data, []byte("PATTERN")) {
		return []*scanner.ScanResult{{SignatureName: "php.shell", SignatureType: "HEX", FilePath: path, DetectionID: "hex.1"}}, nil
	}

	return nil, nil
}

// A clean verdict reached inside a trusted zone describes that path only: the
// same inode under a webroot path must still get the pattern pass.
func TestCleanVerdictFromTrustedZoneIsNotReusedForAnotherPath(t *testing.T) {
	zone := filepath.Join(t.TempDir(), "zone")
	os.MkdirAll(zone, 0o755)
	inZone := filepath.Join(zone, "x.php")
	os.WriteFile(inZone, []byte("<?php PATTERN"), 0o644)

	webroot := filepath.Join(t.TempDir(), "x.php")
	if err := os.Link(inZone, webroot); err != nil {
		t.Skip("hard links unsupported:", err)
	}

	s := pathServer(patternEngine{})
	s.cfg.Scanner.HeuristicExcludePaths = []string{zone + "/**"}
	s.pipeline = scanner.NewPipeline(s.cfg)

	cli := serveOn(t, s, "unix")

	if scanMatched(t, cli, inZone) {
		t.Fatal("pattern signatures must not run inside the trusted zone")
	}

	if !scanMatched(t, cli, webroot) {
		t.Fatal("the zone's clean verdict leaked to a path outside the zone")
	}
}

func TestScanWaitsOutAServerRestart(t *testing.T) {
	cfg := e2eConfig(t, true)
	e := &contentEngine{}

	first, err := NewServer(cfg, []scanner.SignatureEngine{e})
	if err != nil {
		t.Fatal(err)
	}

	ctx1, stop1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() { first.Serve(ctx1); close(done1) }()

	clientCfg := *cfg
	cli, err := NewClient(&clientCfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}

	stop1()
	<-done1

	result := make(chan error, 1)
	path := writeFile(t, "this is EVIL")

	go func() {
		res, err := cli.ScanFile(context.Background(), path)
		if err == nil && len(res) != 1 {
			err = fmt.Errorf("results %v", res)
		}

		result <- err
	}()

	time.Sleep(1500 * time.Millisecond)

	second, err := NewServer(cfg, []scanner.SignatureEngine{e})
	if err != nil {
		t.Fatal(err)
	}

	ctx2, stop2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { second.Serve(ctx2); close(done2) }()

	t.Cleanup(func() { stop2(); <-done2 })

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("the file was lost across a restart: %v", err)
		}

	case <-time.After(20 * time.Second):
		t.Fatal("scan never finished")
	}
}

// failingEngine makes every scan fail.
type failingEngine struct{}

func (failingEngine) Name() string { return "failing" }
func (failingEngine) Scan(context.Context, io.ReadSeeker, string) ([]*scanner.ScanResult, error) {
	return nil, fmt.Errorf("engine broke")
}

// A file whose name contains a fallback marker must not switch path scanning
// off for everyone after a server error.
func TestFileNameCannotDisablePathScanning(t *testing.T) {
	cli := startE2E(t, e2eConfig(t, true), failingEngine{})

	path := filepath.Join(t.TempDir(), "x path scan unsupported unknown message type.php")
	os.WriteFile(path, []byte("x"), 0o644)

	if _, err := cli.ScanFile(context.Background(), path); err == nil {
		t.Fatal("expected the engine failure to be reported")
	}

	if !cli.pathScan.Load() {
		t.Error("a server error for a oddly named file switched path scans off")
	}
}

// blockingEngine holds a scan until released.
type blockingEngine struct{ started, release chan struct{} }

func (e blockingEngine) Name() string { return "blocking" }
func (e blockingEngine) Scan(context.Context, io.ReadSeeker, string) ([]*scanner.ScanResult, error) {
	close(e.started)
	<-e.release

	return nil, nil
}

func TestShutdownDuringAScanDoesNotWaitOutTheIdleTimeout(t *testing.T) {
	e := blockingEngine{started: make(chan struct{}), release: make(chan struct{})}
	s := pathServer(e)

	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	handled := make(chan struct{})

	go func() {
		conn, err := ln.Accept()
		if err == nil {
			s.handleConnection(ctx, conn)
		}

		close(handled)
	}()

	cli, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	path := writeFile(t, "anything")
	protocol.WriteFrame(cli, protocol.MsgScanPathRequest, []byte(path))

	<-e.started
	cancel()
	close(e.release)

	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection handler kept waiting for the idle timeout after shutdown")
	}
}

func TestWorkersFailFastWhileTheServerIsDown(t *testing.T) {
	old := outageWait
	outageWait = 300 * time.Millisecond

	t.Cleanup(func() { outageWait = old })

	cfg := e2eConfig(t, true)

	first, err := NewServer(cfg, []scanner.SignatureEngine{&contentEngine{}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { first.Serve(ctx); close(done) }()

	clientCfg := *cfg

	cli, err := NewClient(&clientCfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}

	stop()
	<-done

	path := writeFile(t, "this is EVIL")

	if _, err := cli.ScanFile(context.Background(), path); !errors.Is(err, ErrServerUnavailable) {
		t.Fatalf("first scan: err = %v, want ErrServerUnavailable", err)
	}

	start := time.Now()

	if _, err := cli.ScanFile(context.Background(), path); !errors.Is(err, ErrServerUnavailable) || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("second scan: err = %v after %v, want an immediate ErrServerUnavailable", err, time.Since(start))
	}
}
