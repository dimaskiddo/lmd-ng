package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRunnerStopCancelsAndWaits(t *testing.T) {
	started := make(chan struct{})
	finished := make(chan struct{})

	r := &runner{run: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		close(finished)
		return ctx.Err()
	}}

	if err := r.Start(nil); err != nil {
		t.Fatal(err)
	}
	<-started

	if err := r.Stop(nil); err != nil {
		t.Fatalf("Stop must not report the cancellation it caused: %v", err)
	}

	select {
	case <-finished:
	default:
		t.Fatal("Stop returned before the component finished shutting down")
	}
}

func TestRunnerStopReportsComponentFailure(t *testing.T) {
	boom := errors.New("boom")
	r := &runner{run: func(ctx context.Context) error { return boom }}

	r.Start(nil)

	deadline := time.After(2 * time.Second)
	for {
		if err := r.Stop(nil); errors.Is(err, boom) {
			return
		}

		select {
		case <-deadline:
			t.Fatal("component failure was not reported by Stop")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestBuildServiceConfigAbsolutizesPaths(t *testing.T) {
	cfg := buildServiceConfig("/usr/local/bin/lmd-ng", ComponentRTP, "conf/config.yaml", "logs/rtp.log", false)

	var gotCfg, gotLog string
	for i, a := range cfg.Arguments {
		switch a {
		case "--config":
			gotCfg = cfg.Arguments[i+1]
		case "--log-file":
			gotLog = cfg.Arguments[i+1]
		}
	}

	if !filepath.IsAbs(gotCfg) || !filepath.IsAbs(gotLog) {
		t.Fatalf("service arguments must be absolute, got config %q log %q", gotCfg, gotLog)
	}

	if cfg.Arguments[0] != "daemon" || cfg.Arguments[1] != "rtp" || cfg.Arguments[2] != "--service" {
		t.Fatalf("unexpected leading arguments: %v", cfg.Arguments)
	}
}

func TestDependenciesOrderRTPAfterDBS(t *testing.T) {
	if len(Dependencies[ComponentRTP]) != 1 || Dependencies[ComponentRTP][0] != ComponentDBS {
		t.Fatalf("RTP must depend on DBS: %v", Dependencies[ComponentRTP])
	}

	if len(serviceDependencies(ComponentDBS, false)) != 0 {
		t.Fatal("DBS must have no dependencies")
	}
}

func TestRunnerExitsWhenTheComponentStopsOnItsOwn(t *testing.T) {
	codes := make(chan int, 1)
	r := &runner{
		run:  func(context.Context) error { return errors.New("boom") },
		exit: func(code int) { codes <- code },
	}

	r.Start(nil)

	select {
	case code := <-codes:
		if code != 1 {
			t.Fatalf("exit code %d, want 1", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a failed component left the service running")
	}
}

func TestRunnerDoesNotExitForARequestedStop(t *testing.T) {
	exited := make(chan int, 1)
	r := &runner{
		run:  func(ctx context.Context) error { <-ctx.Done(); return nil },
		exit: func(code int) { exited <- code },
	}

	r.Start(nil)

	if err := r.Stop(nil); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-exited:
		t.Fatalf("exit(%d) after a requested stop", code)
	default:
	}
}
