package rtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

// A file is scanned right after it is written in these tests.
func init() { scanner.CacheSettle = 0 }

// contentEngine matches any file holding the word EVIL.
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

// e2eConfig builds a complete config for a real server and client on a unix
// socket, with one watched folder.
func e2eConfig(t *testing.T) (cfg *config.Config, watched string) {
	t.Helper()

	dir := t.TempDir()

	watched, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	body := fmt.Sprintf(`app:
  base_path: %s
server:
  network: unix
  socket_path: %s
  allow_path_scan: true
  tls:
    certs_dir: %s
scanner:
  concurrency_limit: 2
  max_filesize: 1M
monitor:
  paths: [%s]
  settle_time: 50ms
  max_wait: 1s
`, dir, filepath.Join(dir, "s.sock"), filepath.Join(dir, "certs"), watched)

	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := config.NewConfigManager(cfgFile)
	if err != nil {
		t.Fatal(err)
	}

	cfg = m.GetConfig()

	if err := protocol.EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	if err := config.EnsureDirectories(cfg); err != nil {
		t.Fatal(err)
	}

	return cfg, watched
}

func startServer(t *testing.T, cfg *config.Config, e scanner.SignatureEngine) {
	t.Helper()

	srv, err := dbs.NewServer(cfg, []scanner.SignatureEngine{e})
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
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()

	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestRTPQuarantinesAMatchingFileAndStopsCleanly(t *testing.T) {
	old := stateInterval
	stateInterval = 20 * time.Millisecond
	t.Cleanup(func() { stateInterval = old })

	cfg, watched := e2eConfig(t)
	engine := &contentEngine{}
	startServer(t, cfg, engine)

	r, err := NewRTP(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	// The server's own goroutines are running once it answers.
	waitUntil(t, "the server", func() bool { return r.dbsClient.Ping(t.Context()) == nil })

	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan error, 1)

	go func() { started <- r.Start(ctx) }()

	waitUntil(t, "state file", func() bool {
		s, err := ReadState(cfg)
		return err == nil && s.Backend != "" && s.WatchedDirs >= 1
	})

	bad := writeFile(t, watched, "shell.php", "<?php EVIL ?>")
	good := writeFile(t, watched, "index.php", "<?php echo 1; ?>")

	waitUntil(t, "the matching file to leave its folder", func() bool {
		_, err := os.Lstat(bad)
		return errors.Is(err, os.ErrNotExist)
	})

	entries, err := r.quarantineMgr.List(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine holds %d entries, err %v; want 1", len(entries), err)
	}

	if entries[0].OriginalPath != bad {
		t.Errorf("quarantined %q, want %q", entries[0].OriginalPath, bad)
	}

	waitUntil(t, "state to show the detection", func() bool {
		s, err := ReadState(cfg)
		return err == nil && s.Detections == 1 && s.Scans >= 2 && !s.Paused
	})

	if _, err := os.Stat(good); err != nil {
		t.Errorf("the clean file was touched: %v", err)
	}

	cancel()

	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("Start returned %v after cancel", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return")
	}

	if err := r.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	if _, err := ReadState(cfg); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a stopped RTP left its state file behind: %v", err)
	}

	waitUntil(t, "goroutines to exit", func() bool { return runtime.NumGoroutine() <= base })
}

func TestStartFailsWhenTheServerIsNeverReached(t *testing.T) {
	cfg, _ := e2eConfig(t)

	r, err := NewRTP(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := r.Start(ctx); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "DBS server") {
		t.Fatalf("Start = %v, want a DBS wait error wrapping context.Canceled", err)
	}

	if err := r.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestNewRTPReportsWhatIsMissing(t *testing.T) {
	cfg, _ := e2eConfig(t)
	cfg.Monitor.SettleTime = "soon"

	if _, err := NewRTP(cfg, nil); err == nil || !strings.Contains(err.Error(), "monitor") {
		t.Errorf("err = %v, want the monitor named", err)
	}

	cfg, _ = e2eConfig(t)
	cfg.Server.TLS.CertsDir = filepath.Join(t.TempDir(), "none")
	cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile, cfg.Server.TLS.CAFile = "", "", ""
	cfg.Server.TLS.ClientCertFile, cfg.Server.TLS.ClientKeyFile = "", ""

	if _, err := NewRTP(cfg, nil); err == nil || !strings.Contains(err.Error(), "DBS client") {
		t.Errorf("err = %v, want the DBS client named", err)
	}
}

func TestScanAndActSkipsMissingFilesAndLinksLeavingTheWatchedFolders(t *testing.T) {
	cfg, watched := e2eConfig(t)
	engine := &contentEngine{}
	startServer(t, cfg, engine)

	r, err := NewRTP(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { r.dbsClient.Close() })

	ctx := t.Context()

	if res, action := r.scanAndAct(ctx, filepath.Join(watched, "gone.php")); res != nil || action != scanner.ActionNone {
		t.Fatalf("a deleted file gave %v %v", res, action)
	}

	outside := writeFile(t, t.TempDir(), "outside.txt", "EVIL")
	link := filepath.Join(watched, "link.txt")

	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	if res, action := r.scanAndAct(ctx, link); res != nil || action != scanner.ActionNone {
		t.Fatalf("a link out of scope gave %v %v", res, action)
	}

	if n := engine.scans.Load(); n != 0 {
		t.Fatalf("DBS scanned %d files that were missing or out of scope", n)
	}

	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("the file behind the link was touched: %v", err)
	}

	r.pausedUntil.Store(untilResumed)

	scansBefore := r.scans.Load()
	evil := writeFile(t, watched, "paused.php", "EVIL")

	if res, action := r.scanAndAct(ctx, evil); res != nil || action != scanner.ActionNone {
		t.Fatalf("a paused RTP gave %v %v", res, action)
	}

	if n := engine.scans.Load(); n != 0 || r.scans.Load() != scansBefore {
		t.Fatalf("a paused RTP scanned (engine %d, counted %d more)", n, r.scans.Load()-scansBefore)
	}
}

func TestScanAndActReportsAndActsOnAMatch(t *testing.T) {
	cfg, watched := e2eConfig(t)
	startServer(t, cfg, &contentEngine{})

	r, err := NewRTP(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { r.dbsClient.Close() })

	clean := writeFile(t, watched, "ok.php", "fine")

	if res, action := r.scanAndAct(t.Context(), clean); len(res) != 0 || action != scanner.ActionNone {
		t.Fatalf("clean file gave %v %v", res, action)
	}

	evil := writeFile(t, watched, "bad.php", "EVIL")

	res, action := r.scanAndAct(t.Context(), evil)
	if len(res) != 1 || res[0].SignatureName != "Test.Evil" || action != scanner.ActionQuarantined {
		t.Fatalf("got %v %v, want Test.Evil quarantined", res, action)
	}

	if _, err := os.Lstat(evil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("quarantined file still in place: %v", err)
	}

	if r.detections.Load() != 1 || r.scans.Load() != 2 {
		t.Fatalf("detections %d scans %d, want 1 and 2", r.detections.Load(), r.scans.Load())
	}
}

func TestScanAndActAsksForARecheckWhenTheServerIsDown(t *testing.T) {
	cfg, watched := e2eConfig(t)

	r, err := NewRTP(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { r.dbsClient.Close() })

	// The file exists before monitoring starts, so only a recheck can bring it up.
	file := writeFile(t, watched, "missed.php", "EVIL")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { r.monitor.Start(ctx); close(done) }()

	t.Cleanup(func() {
		cancel()
		<-done
		r.monitor.Stop()
	})

	// A first scan that waits out its deadline marks the server as down, so the
	// next one fails at once and is not held for the outage wait.
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	_, err = r.dbsClient.ScanFile(short, file)

	stop()

	if !errors.Is(err, dbs.ErrServerUnavailable) {
		t.Fatalf("priming scan: %v, want ErrServerUnavailable", err)
	}

	if res, action := r.scanAndAct(ctx, file); res != nil || action != scanner.ActionNone {
		t.Fatalf("an unreachable server gave %v %v", res, action)
	}

	waitUntil(t, "the monitor to pick the file up again", func() bool { return r.monitor.Stats().Events >= 1 })

	if _, err := os.Stat(file); err != nil {
		t.Fatalf("a file that could not be scanned must stay in place: %v", err)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(10 * time.Millisecond)
	}
}
