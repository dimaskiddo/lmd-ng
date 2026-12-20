package rtp

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/monitor"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

func testRTP(t *testing.T) *RTP {
	t.Helper()

	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()
	cfg.Monitor.Paths = []string{t.TempDir()}
	cfg.Monitor.SettleTime = "50ms"
	cfg.Monitor.MaxWait = "1s"
	cfg.Monitor.MaxPending = 10
	cfg.Scanner.ConcurrencyLimit = 1

	mon, err := monitor.NewMonitor(cfg, func(context.Context, string) ([]*scanner.ScanResult, scanner.Action) { return nil, scanner.ActionNone }, nil)
	if err != nil {
		t.Fatal(err)
	}

	return &RTP{cfg: cfg, monitor: mon, poke: make(chan struct{}, 1), recheck: func(context.Context, time.Time) {}}
}

func TestPublishStateWritesRefreshesAndRemovesTheFile(t *testing.T) {
	old := stateInterval
	stateInterval = 20 * time.Millisecond
	t.Cleanup(func() { stateInterval = old })

	r := testRTP(t)
	r.detections.Add(3)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { r.publishState(ctx); close(done) }()

	var first *State

	deadline := time.Now().Add(3 * time.Second)
	for first == nil && time.Now().Before(deadline) {
		first, _ = ReadState(r.cfg)
		time.Sleep(5 * time.Millisecond)
	}

	if first == nil {
		t.Fatal("state file never appeared")
	}

	if first.PID != os.Getpid() || first.Detections != 3 || first.Backend == "" || !first.Running(time.Now()) {
		t.Errorf("state = %+v", first)
	}

	time.Sleep(80 * time.Millisecond)

	if later, _ := ReadState(r.cfg); later == nil || !later.Updated.After(first.Updated) {
		t.Error("state is not refreshed while RTP runs")
	}

	cancel()
	<-done

	if _, err := ReadState(r.cfg); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a stopped RTP must remove its state file, got %v", err)
	}
}

func TestStateRunningRequiresAFreshFile(t *testing.T) {
	now := time.Now()

	if !(&State{Updated: now.Add(-StateMaxAge / 2)}).Running(now) {
		t.Error("a recent state means running")
	}
	if (&State{Updated: now.Add(-2 * StateMaxAge)}).Running(now) {
		t.Error("a stale state (RTP crashed or was killed) must not count as running")
	}

	var nilState *State
	if nilState.Running(now) {
		t.Error("no state means not running")
	}
}

func TestReadStateReportsDamagedFile(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()

	os.MkdirAll(filepath.Dir(StatePath(cfg)), 0o755)
	os.WriteFile(StatePath(cfg), []byte("{broken"), 0o644)

	if _, err := ReadState(cfg); err == nil {
		t.Error("expected an error for a damaged state file")
	}
}
