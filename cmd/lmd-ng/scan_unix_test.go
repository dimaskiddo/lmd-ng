//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func TestScanCancelledBySignalReportsAnEarlyStop(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	for i := 0; i < 3000; i++ {
		env.file(t, fmt.Sprintf("tree/d%02d/f-%04d.txt", i%30, i), fmt.Sprintf("clean file number %d", i))
	}

	// The test's own handler keeps a signal sent before the scan listens from
	// ending the process.
	hold := make(chan os.Signal, 64)
	signal.Notify(hold, os.Interrupt)

	defer signal.Stop(hold)

	done := make(chan struct{})

	var (
		r      status.Report
		runErr error
	)

	go func() {
		defer close(done)

		r, runErr = env.reportOf(t, "scan", filepath.Join(env.dir, "tree"))
	}()

	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()

	deadline := time.After(60 * time.Second)

wait:
	for {
		select {
		case <-done:
			break wait

		case <-tick.C:
			syscall.Kill(os.Getpid(), syscall.SIGINT)

		case <-deadline:
			t.Fatal("the scan did not stop on an interrupt")
		}
	}

	if runErr != nil {
		t.Fatalf("a stopped scan is not a failure: %v", runErr)
	}

	if got := find(t, r, "Result"); got.Severity != status.Warn || got.Value != "stopped before it finished" {
		t.Errorf("Result = %+v", got)
	}

	if r.Headline != "Scan stopped early, no threats found so far" {
		t.Errorf("headline = %q", r.Headline)
	}
}
