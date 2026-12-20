package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	kservice "github.com/kardianos/service"
	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/service"
)

// runUntilCancelled starts fn in the background and returns a stop function
// that cancels it and reports what it returned.
func runUntilCancelled(t *testing.T, fn func(ctx context.Context) error) (stop func() error) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() { done <- fn(ctx) }()

	t.Cleanup(cancel)

	return func() error {
		cancel()

		select {
		case err := <-done:
			return err

		case <-time.After(15 * time.Second):
			t.Fatal("the component did not stop when its context ended")

			return nil
		}
	}
}

func waitForDBS(t *testing.T, cfg *config.Config) *dbs.Client {
	t.Helper()

	client, err := dbs.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(client.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := client.WaitForServer(ctx); err != nil {
		t.Fatalf("the database server did not come up: %v", err)
	}

	return client
}

func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()

	deadline := time.Now().Add(limit)

	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(50 * time.Millisecond)
	}
}

func TestRunDBSServesScansUntilItsContextEnds(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	cfg := env.loadConfig(t)
	stop := runUntilCancelled(t, func(ctx context.Context) error { return runDBS(ctx, cfg) })
	client := waitForDBS(t, cfg)

	bad := env.file(t, "tree/bad.txt", malwareBody)

	results, err := client.ScanFile(context.Background(), bad)
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}

	if len(results) != 1 || results[0].SignatureName != malwareName {
		t.Fatalf("results = %+v, want one %s", results, malwareName)
	}

	good := env.file(t, "tree/good.txt", "harmless")
	if results, err := client.ScanFile(context.Background(), good); err != nil || len(results) != 0 {
		t.Errorf("a clean file gave %+v, %v", results, err)
	}

	if err := stop(); err != nil {
		t.Errorf("runDBS returned %v on shutdown", err)
	}

	if _, err := os.Stat(cfg.Server.SocketPath); !os.IsNotExist(err) {
		t.Errorf("the socket is still there after shutdown: %v", err)
	}
}

func TestRunDBSFailsWhenTheSocketCannotBeCreated(t *testing.T) {
	env := newCLIEnv(t, "")
	cfg := env.loadConfig(t)

	blocker := env.file(t, "blocker", "a file, not a folder")
	cfg.Server.SocketPath = filepath.Join(blocker, "s.sock")

	if err := runDBS(context.Background(), cfg); err == nil {
		t.Fatal("runDBS started with an unusable socket path")
	}
}

func TestRunDBSFailsOnABadUpdateSchedule(t *testing.T) {
	env := newCLIEnv(t, "")
	cfg := env.loadConfig(t)

	cfg.Scheduler.UpdateInterval = "not a cron spec"

	if err := runDBS(context.Background(), cfg); err == nil {
		t.Fatal("runDBS started with an update interval that cannot run")
	}

	if _, err := os.Stat(cfg.Server.SocketPath); !os.IsNotExist(err) {
		t.Errorf("the failed start left its socket behind: %v", err)
	}
}

func TestRunRTPQuarantinesAFileThatAppearsInAWatchedFolder(t *testing.T) {
	watch := t.TempDir()
	env := newCLIEnv(t, "monitor:\n  paths: ["+watch+"]\n  settle_time: \"200ms\"\n  max_wait: \"1s\"\n")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	cfg := env.loadConfig(t)

	stopDBS := runUntilCancelled(t, func(ctx context.Context) error { return runDBS(ctx, cfg) })
	waitForDBS(t, cfg)

	stopRTP := runUntilCancelled(t, func(ctx context.Context) error { return runRTP(ctx, cfg) })

	waitFor(t, 15*time.Second, "the protector to publish its state", func() bool {
		st, err := rtp.ReadState(cfg)

		return err == nil && st.Running(time.Now())
	})

	bad := filepath.Join(watch, "dropped.txt")
	if err := os.WriteFile(bad, []byte(malwareBody), 0o644); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 20*time.Second, "the dropped file to be quarantined", func() bool {
		_, err := os.Stat(bad)

		return os.IsNotExist(err)
	})

	if n := quarantinedCount(t, env); n != 1 {
		t.Errorf("quarantine holds %d files, want 1", n)
	}

	if err := stopRTP(); err != nil {
		t.Errorf("runRTP returned %v on shutdown", err)
	}

	if err := stopDBS(); err != nil {
		t.Errorf("runDBS returned %v on shutdown", err)
	}
}

func TestBuildEnginesWithAndWithoutClamAV(t *testing.T) {
	env := newCLIEnv(t, "")
	cfg := env.loadConfig(t)

	engines, err := buildEngines(cfg)
	if err != nil || len(engines) != 1 {
		t.Fatalf("default: %d engines, err %v, want the LMD engine alone", len(engines), err)
	}

	cfg.Scanner.ClamAVEnabled = true

	engines, err = buildEngines(cfg)
	if err != nil {
		t.Fatalf("with ClamAV on: %v", err)
	}

	// With no databases installed the ClamAV engine is left out or empty, but
	// the LMD engine always stays.
	if len(engines) < 1 || len(engines) > 2 {
		t.Errorf("with ClamAV on: %d engines", len(engines))
	}
}

func TestDefaultLogFileAndLogPathFor(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.LogsDir = filepath.Join("var", "logs")
	cfg.Logging.FilePath = filepath.Join("var", "main.log")

	if got, want := defaultLogFile(cfg, "dbs"), filepath.Join("var", "logs", "lmd-ng-dbs.log"); got != want {
		t.Errorf("defaultLogFile = %q, want %q", got, want)
	}

	newCmd := func(flag string) *cobra.Command {
		c := &cobra.Command{Use: "x"}
		c.Flags().String("log-file", "", "")

		if flag != "" {
			c.Flags().Set("log-file", flag)
		}

		return c
	}

	for _, tc := range []struct {
		name, component, flag, want string
	}{
		{"component default", "rtp", "", filepath.Join("var", "logs", "lmd-ng-rtp.log")},
		{"daemon uses the configured file", "daemon", "", filepath.Join("var", "main.log")},
		{"flag wins for a component", "dbs", "custom.log", "custom.log"},
		{"flag wins for the daemon", "daemon", "custom.log", "custom.log"},
	} {
		if got := logPathFor(newCmd(tc.flag), tc.component)(cfg); got != tc.want {
			t.Errorf("%s: logPathFor = %q, want %q", tc.name, got, tc.want)
		}
	}

	// The path is worked out again for every config, so a reload takes effect.
	next := &config.Config{}
	next.Logging.FilePath = "other.log"

	if got := logPathFor(newCmd(""), "daemon")(next); got != "other.log" {
		t.Errorf("a reloaded config gave %q", got)
	}
}

func TestVerifyDependenciesNeedsNothingOfADatabaseServerHost(t *testing.T) {
	env := newCLIEnv(t, "")
	cfg := env.loadConfig(t)

	if err := verifyDependencies(cfg, service.ComponentDBS); err != nil {
		t.Errorf("DBS depends on nothing, got %v", err)
	}

	cfg.Server.RemoteAddress = "unix:" + filepath.Join(env.dir, "elsewhere.sock")

	if err := verifyDependencies(cfg, service.ComponentRTP); err != nil {
		t.Errorf("a remote-client host has no local DBS to wait for, got %v", err)
	}
}

func TestRunBothStartsServerAndProtectorAndStopsThemTogether(t *testing.T) {
	watch := t.TempDir()
	env := newCLIEnv(t, "monitor:\n  paths: ["+watch+"]\n")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	cfg := env.loadConfig(t)
	stop := runUntilCancelled(t, func(ctx context.Context) error { return runBoth(ctx, cfg) })

	client := waitForDBS(t, cfg)
	if err := client.Ping(context.Background()); err != nil {
		t.Errorf("the server of the combined daemon does not answer: %v", err)
	}

	waitFor(t, 15*time.Second, "the protector to publish its state", func() bool {
		st, err := rtp.ReadState(cfg)

		return err == nil && st.Running(time.Now())
	})

	if err := stop(); err != nil {
		t.Errorf("runBoth returned %v on shutdown", err)
	}
}

func TestStatusNameOfAServiceState(t *testing.T) {
	running, stopped, other := kservice.StatusRunning, kservice.StatusStopped, kservice.StatusUnknown

	for _, tc := range []struct {
		in   *kservice.Status
		want string
	}{{&running, "running"}, {&stopped, "stopped"}, {&other, "unknown"}, {nil, "unknown"}} {
		if got := statusName(tc.in); got != tc.want {
			t.Errorf("statusName = %q, want %q", got, tc.want)
		}
	}
}

func TestDaemonATPStubOnlyWarns(t *testing.T) {
	env := newCLIEnv(t, "")

	if _, err := env.runCLI(t, "daemon", "atp"); err != nil {
		t.Fatalf("daemon atp: %v", err)
	}
}
