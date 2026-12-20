//go:build !windows

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDesktopAgentRunsUntilItIsToldToStop(t *testing.T) {
	env := newCLIEnv(t, "")

	stopped := make(chan error, 1)

	go func() {
		_, err := env.runCLIOut(t, "desktop", "--socket", filepath.Join(env.dir, "nobody-listens.sock"))
		stopped <- err
	}()

	// The agent installs its signal handler first thing; the pause covers
	// that and the first failed dial.
	time.Sleep(500 * time.Millisecond)

	select {
	case err := <-stopped:
		t.Fatalf("the agent ended on its own: %v", err)
	default:
	}

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("the agent ended with %v after SIGTERM", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the agent ignored SIGTERM")
	}
}
