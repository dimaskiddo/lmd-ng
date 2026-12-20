package main

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

const (
	malwareBody = "this is the seeded test malware body"
	malwareName = "Test.Malware.Seeded"
)

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))

	return hex.EncodeToString(sum[:])
}

// loadConfig reads the env's config the way a command does, with the folders
// and certificates in place.
func (e *cliEnv) loadConfig(t *testing.T) *config.Config {
	t.Helper()

	mgr, err := config.NewConfigManager(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := mgr.GetConfig()

	if err := config.EnsureDirectories(cfg); err != nil {
		t.Fatal(err)
	}

	if err := protocol.EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	return cfg
}

// startDBS runs a real database server on the env's socket from buildEngines
// and returns once it answers. It stops when the test ends.
func (e *cliEnv) startDBS(t *testing.T) *dbs.Server {
	t.Helper()

	cfg := e.loadConfig(t)

	engines, err := buildEngines(cfg)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := dbs.NewServer(cfg, engines)
	if err != nil {
		t.Fatal(err)
	}

	srv.EngineFactory = buildEngines

	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup

	wg.Add(1)

	go func() {
		defer wg.Done()

		srv.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		srv.Shutdown()
		wg.Wait()
	})

	client, err := dbs.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	wait, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()

	if err := client.WaitForServer(wait); err != nil {
		t.Fatalf("the test database server did not come up: %v", err)
	}

	return srv
}

func quarantinedCount(t *testing.T, env *cliEnv) int {
	t.Helper()

	r, err := env.reportOf(t, "quarantine", "list")
	if err != nil {
		t.Fatalf("quarantine list: %v", err)
	}

	n := 0

	for _, it := range r.Items {
		if it.Section == "Quarantined files" {
			n++
		}
	}

	return n
}

func TestScanFindsAndQuarantinesWithLocalSignatures(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	target := env.file(t, "tree/bad.txt", malwareBody)
	env.file(t, "tree/good.txt", "nothing wrong here")

	r, err := env.reportOf(t, "scan", filepath.Dir(target))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	if got := find(t, r, "Checked by").Value; got != "local signatures" {
		t.Errorf("Checked by = %q, want local signatures", got)
	}

	q := find(t, r, "Quarantined")
	if !strings.Contains(q.Value, target) || !strings.Contains(q.Value, malwareName) {
		t.Errorf("Quarantined item = %q, want the path and signature", q.Value)
	}

	if r.Headline != "1 threat found (1 handled)" {
		t.Errorf("headline = %q", r.Headline)
	}

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("the detected file is still in place: %v", err)
	}

	if _, err := os.Stat(filepath.Join(env.dir, "tree", "good.txt")); err != nil {
		t.Errorf("the clean file was touched: %v", err)
	}

	if n := quarantinedCount(t, env); n != 1 {
		t.Errorf("quarantine holds %d files, want 1", n)
	}
}

func TestScanWithNoThreatsSaysSo(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	dir := filepath.Dir(env.file(t, "tree/good.txt", "nothing wrong here"))

	r, err := env.reportOf(t, "scan", dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	if r.Headline != "No threats found" || r.Verdict != status.Succeeded {
		t.Errorf("headline %q, verdict %q", r.Headline, r.Verdict)
	}

	if got := find(t, r, "Threats").Value; got != "none" {
		t.Errorf("Threats = %q", got)
	}
}

func TestScanThroughTheDatabaseServer(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)
	env.startDBS(t)

	target := env.file(t, "tree/bad.txt", malwareBody)

	r, err := env.reportOf(t, "scan", filepath.Dir(target))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	if got := find(t, r, "Checked by").Value; got != "database server" {
		t.Errorf("Checked by = %q, want database server", got)
	}

	if !strings.Contains(find(t, r, "Quarantined").Value, malwareName) {
		t.Errorf("the detection was not quarantined: %+v", r.Items)
	}

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("the detected file is still in place: %v", err)
	}
}

func TestScanOfARemoteHostNeverFallsBackToLocalSignatures(t *testing.T) {
	env := newCLIEnv(t, "")

	cfgBody, err := os.ReadFile(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(env.dir, "missing.sock")

	remote := strings.Replace(string(cfgBody), "server:\n", "server:\n  remote_address: unix:"+sock+"\n", 1)
	if err := os.WriteFile(env.cfgPath, []byte(remote), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Dir(env.file(t, "tree/a.txt", "x"))

	r, runErr := env.reportOf(t, "scan", dir)
	if !errors.Is(runErr, errReported) {
		t.Fatalf("err = %v, want errReported", runErr)
	}

	if r.Verdict != status.Failed || r.Headline != "Scan failed" {
		t.Errorf("verdict %q headline %q", r.Verdict, r.Headline)
	}

	if got := find(t, r, "Checked by").Value; !strings.Contains(got, "database server at ") {
		t.Errorf("Checked by = %q", got)
	}

	if find(t, r, "Database server").Severity != status.Fail {
		t.Errorf("an unreachable database server is not a failure: %+v", r.Items)
	}
}

func TestScanCapsTheListedDetections(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	const total = maxListedDetections + 5

	for i := 0; i < total; i++ {
		env.file(t, fmt.Sprintf("tree/bad-%03d.txt", i), malwareBody)
	}

	r, err := env.reportOf(t, "scan", filepath.Join(env.dir, "tree"))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	listed := 0

	for _, it := range r.Items {
		if it.Section == "Detections" && it.Label == "Quarantined" {
			listed++
		}
	}

	if listed != maxListedDetections {
		t.Errorf("%d detections listed, want %d", listed, maxListedDetections)
	}

	if got := find(t, r, "More").Value; got != "and 5 more, see the log" {
		t.Errorf("More = %q", got)
	}

	if want := fmt.Sprintf("%d threats found (%d handled)", total, total); r.Headline != want {
		t.Errorf("headline = %q, want %q", r.Headline, want)
	}
}

func TestScanLogFileFlagWritesThere(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	dir := filepath.Dir(env.file(t, "tree/good.txt", "fine"))
	logFile := filepath.Join(env.dir, "own-scan.log")

	if _, err := env.reportOf(t, "scan", dir, "--log-file", logFile); err != nil {
		t.Fatalf("scan: %v", err)
	}

	body, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("the scan wrote no log file: %v", err)
	}

	if !strings.Contains(string(body), "On-Demand scan completed") {
		t.Errorf("log file lacks the scan summary:\n%s", body)
	}
}
