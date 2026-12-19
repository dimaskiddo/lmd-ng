package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestScanSchedulerStopsWithItsContextAndStopIsRepeatable(t *testing.T) {
	s, err := NewScanScheduler(&config.Config{}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { s.Start(ctx); close(done) }()

	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after its context ended")
	}

	s.Stop() // the daemon stops it again while shutting down
	s.Stop()
}

func TestScanSchedulerRejectsABadSchedule(t *testing.T) {
	cfg := &config.Config{}
	cfg.Scheduler.ScanInterval = "not a schedule"

	if _, err := NewScanScheduler(cfg, nil, nil, nil); err == nil {
		t.Fatal("a bad cron schedule must be an error")
	}
}
