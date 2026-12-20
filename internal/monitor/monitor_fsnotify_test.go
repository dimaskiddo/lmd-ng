//go:build !darwin

package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/dimaskiddo/lmd-ng/internal/config"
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

type fsnotifyRig struct {
	root string
	mon  *Monitor
	om   *otherMonitor
	rec  *scanRecorder
	done chan struct{}
	err  error // Start result, valid once done is closed
	stop context.CancelFunc
}

func (r *fsnotifyRig) path(name string) string { return filepath.Join(r.root, name) }

func (r *fsnotifyRig) write(t *testing.T, name, content string) {
	t.Helper()

	p := r.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newFsnotifyRig builds the fsnotify backend directly, as the fallback does
// when inotify cannot be set up. Existing files are written before start.
func newFsnotifyRig(t *testing.T, before func(root string), exclude ...string) *fsnotifyRig {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if before != nil {
		before(root)
	}

	cfg := &config.Config{}
	cfg.App.BasePath = filepath.Join(root, ".base")
	cfg.Quarantine.Path = filepath.Join(root, ".q")
	cfg.Monitor.Paths = []string{root}

	for _, e := range exclude {
		cfg.Monitor.ExcludeDirs = append(cfg.Monitor.ExcludeDirs, filepath.Join(root, e))
	}

	rec := newScanRecorder()
	m := newTestMonitor(cfg, rec.scan, nil)

	impl, err := newFsnotifyMonitor(m)
	if err != nil {
		t.Fatal(err)
	}

	m.impl = impl

	ctx, cancel := context.WithCancel(context.Background())
	r := &fsnotifyRig{root: root, mon: m, om: impl.(*otherMonitor), rec: rec, done: make(chan struct{}), stop: cancel}

	go func() { r.err = m.Start(ctx); close(r.done) }()

	t.Cleanup(func() {
		cancel()

		select {
		case <-r.done:
		case <-time.After(3 * time.Second):
			t.Error("monitor did not stop")
		}
	})

	return r
}

func TestFsnotifyScansWritesInTheWholeTree(t *testing.T) {
	r := newFsnotifyRig(t, func(root string) { os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o755) })

	if backend, dirs := r.mon.impl.Info(); backend != "fsnotify" || dirs != 3 {
		t.Fatalf("Info = %s, %d; want fsnotify, 3 (root and both subfolders)", backend, dirs)
	}

	r.write(t, "top.php", "x")
	r.write(t, "sub/deep/low.php", "x")

	waitFor(t, "scan of both files", func() bool {
		return r.rec.count(r.path("top.php")) >= 1 && r.rec.count(r.path("sub/deep/low.php")) >= 1
	})

	if st := r.mon.Stats(); st.Backend != "fsnotify" || st.Events == 0 {
		t.Fatalf("Stats = %+v", st)
	}
}

func TestFsnotifyWatchesNewSubfoldersAndScansTheirFiles(t *testing.T) {
	r := newFsnotifyRig(t, nil)

	r.write(t, "new/deep/first.php", "x")
	waitFor(t, "file written together with its folder", func() bool { return r.rec.count(r.path("new/deep/first.php")) >= 1 })
	waitFor(t, "watches for the new folders", func() bool { _, n := r.om.Info(); return n == 3 })

	r.write(t, "new/deep/later.php", "y")
	waitFor(t, "file written after the folder was watched", func() bool { return r.rec.count(r.path("new/deep/later.php")) >= 1 })
}

func TestFsnotifyScansRenamedFileAndIgnoresExcludedAndQuarantine(t *testing.T) {
	r := newFsnotifyRig(t, func(root string) {
		os.MkdirAll(filepath.Join(root, "cache"), 0o755)
		os.MkdirAll(filepath.Join(root, ".q"), 0o755)
	}, "cache")

	r.write(t, "cache/skip.php", "x")
	r.write(t, ".q/held.quarantined", "x")
	r.write(t, "a.php", "x")
	waitFor(t, "first scan", func() bool { return r.rec.count(r.path("a.php")) >= 1 })

	if err := os.Rename(r.path("a.php"), r.path("b.php")); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "scan under the new name", func() bool { return r.rec.count(r.path("b.php")) >= 1 })
	time.Sleep(150 * time.Millisecond)

	if n := r.rec.count(r.path("cache/skip.php")) + r.rec.count(r.path(".q/held.quarantined")); n != 0 {
		t.Fatalf("excluded or quarantine files scanned %d times", n)
	}
}

func TestFsnotifyOverflowTriggersARecheckAndOtherErrorsAreSurvived(t *testing.T) {
	r := newFsnotifyRig(t, func(root string) { os.WriteFile(filepath.Join(root, "missed.php"), []byte("x"), 0o644) })

	send := func(err error) {
		select {
		case r.om.watcher.Errors <- err:
		case <-time.After(3 * time.Second):
			t.Fatal("the event loop is not reading errors")
		}
	}

	send(errors.New("transient"))
	r.write(t, "after.php", "x")
	waitFor(t, "event loop still running", func() bool { return r.rec.count(r.path("after.php")) >= 1 })

	if n := r.rec.count(r.path("missed.php")); n != 0 {
		t.Fatalf("a file never written during monitoring was scanned %d times", n)
	}

	send(fsnotify.ErrEventOverflow)
	waitFor(t, "recheck of recently changed files", func() bool { return r.rec.count(r.path("missed.php")) >= 1 })
}

func TestFsnotifyStopAfterCancelReturnsCleanlyAndLeavesNoGoroutines(t *testing.T) {
	base := runtime.NumGoroutine()

	r := newFsnotifyRig(t, nil)
	r.write(t, "a.php", "x")
	waitFor(t, "scan", func() bool { return r.rec.count(r.path("a.php")) >= 1 })

	r.stop()

	<-r.done

	if r.err != nil {
		t.Fatalf("Start = %v after cancel", r.err)
	}

	if err := r.mon.Stop(); err != nil {
		t.Fatalf("Stop = %v", err)
	}

	waitFor(t, "goroutines to exit", func() bool { return runtime.NumGoroutine() <= base })
}
