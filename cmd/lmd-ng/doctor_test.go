package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func TestDoctorOnAHealthyInstallWithAServer(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")
	env.startDBS(t)

	r, err := env.reportOf(t, "doctor")
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}

	for _, label := range []string{"Base folder", "Quarantine folder", "Signatures folder", "Certificates", "Test scan"} {
		if it := find(t, r, label); it.Severity != status.Good {
			t.Errorf("%s = %+v, want ok", label, it)
		}
	}

	if got := find(t, r, "Config file").Value; got != env.cfgPath {
		t.Errorf("Config file = %q, want %q", got, env.cfgPath)
	}

	if got := find(t, r, "Alerts").Value; !strings.Contains(got, "--test-notify") {
		t.Errorf("Alerts = %q, want the hint for --test-notify", got)
	}

	if got := find(t, r, "Database server"); got.Severity != status.Good {
		t.Errorf("Database server = %+v", got)
	}
}

func TestDoctorWithoutAServerCannotRunTheTestScan(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")

	r, err := env.reportOf(t, "doctor")
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}

	if r.Verdict != status.NotProtected {
		t.Errorf("verdict = %q", r.Verdict)
	}

	if got := find(t, r, "Database server"); got.Severity != status.Fail {
		t.Errorf("Database server = %+v", got)
	}

	for _, it := range r.Items {
		if it.Label == "Test scan" && it.Severity == status.Good {
			t.Errorf("a test scan passed with no server: %+v", it)
		}
	}
}

func TestDoctorTestNotifyWithNoChannels(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")

	r, err := env.reportOf(t, "doctor", "--test-notify")
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}

	if got := find(t, r, "Alerts"); strings.Contains(got.Value, "--test-notify") {
		t.Errorf("Alerts = %q, the test was asked for but not run", got.Value)
	}
}

func TestProbeScanReachesTheServerAndLeavesNoFileBehind(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")
	env.startDBS(t)

	cfg := env.loadConfig(t)

	took, err := probeScan(cfg)(context.Background())
	if err != nil {
		t.Fatalf("probeScan: %v", err)
	}

	if took <= 0 {
		t.Errorf("took = %v", took)
	}

	left, _ := filepath.Glob(filepath.Join(cfg.ScanTempDir(), config.ScanTempPrefix+"doctor-*"))
	if len(left) != 0 {
		t.Errorf("the probe file was left behind: %v", left)
	}
}

func TestProbeScanWithNoServerFails(t *testing.T) {
	env := newCLIEnv(t, "")
	cfg := env.loadConfig(t)

	// The client waits for a restarting server; the deadline ends that wait.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	if _, err := probeScan(cfg)(ctx); err == nil {
		t.Fatal("probeScan succeeded with no database server")
	}

	left, _ := filepath.Glob(filepath.Join(cfg.ScanTempDir(), config.ScanTempPrefix+"doctor-*"))
	if len(left) != 0 {
		t.Errorf("the probe file was left behind: %v", left)
	}
}

func TestProbeScanWithAnUnwritableTempFolderFails(t *testing.T) {
	env := newCLIEnv(t, "")
	env.startDBS(t)

	cfg := env.loadConfig(t)

	blocker := filepath.Join(env.dir, "blocker")
	if err := os.WriteFile(blocker, []byte("a file where a folder must go"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg.App.BasePath = blocker

	if _, err := probeScan(cfg)(context.Background()); err == nil {
		t.Fatal("probeScan succeeded although it could not write its file")
	}
}
