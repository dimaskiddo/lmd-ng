//go:build !darwin

package monitor

import (
	"context"
	"testing"
)

func TestClosedWatcherIsAFailureOnlyBeforeShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	if closedWatcher(ctx, "event") == nil {
		t.Error("a watcher closing under a live context must be reported")
	}

	cancel()

	if err := closedWatcher(ctx, "event"); err != nil {
		t.Errorf("a watcher closed by Stop after shutdown is not an error: %v", err)
	}
}
