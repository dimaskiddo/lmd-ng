//go:build linux

package monitor

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

type inotifyHarness struct {
	root string
	mon  *Monitor
	mu   sync.Mutex
	got  map[string]int
}

func (h *inotifyHarness) scans(name string) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.got[filepath.Join(h.root, name)]
}

// newInotifyHarness starts a real Monitor with the native backend on a temp dir.
func newInotifyHarness(t *testing.T, exclude ...string) *inotifyHarness {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.App.BasePath = filepath.Join(root, ".base")
	cfg.Quarantine.Path = filepath.Join(root, ".q")
	cfg.Monitor.Paths = []string{root}
	cfg.Monitor.SettleTime = "50ms"
	cfg.Monitor.MaxWait = "2s"
	cfg.Monitor.MaxPending = 1000
	cfg.Scanner.ConcurrencyLimit = 2
	for _, e := range exclude {
		cfg.Monitor.ExcludeDirs = append(cfg.Monitor.ExcludeDirs, filepath.Join(root, e))
	}

	h := &inotifyHarness{root: root, got: map[string]int{}}

	m, err := NewMonitor(cfg, func(ctx context.Context, p string) ([]*scanner.ScanResult, scanner.Action) {
		h.mu.Lock()
		h.got[p]++
		h.mu.Unlock()

		return nil, scanner.ActionNone
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := m.impl.(*inotifyMonitor); !ok {
		t.Skip("native inotify backend not available here")
	}

	h.mon = m

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { m.Start(ctx); close(done) }()

	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("monitor did not stop")
		}
	})

	return h
}

func (h *inotifyHarness) write(t *testing.T, name, content string) {
	t.Helper()

	p := filepath.Join(h.root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInotifyScansLargeUploadOnceAfterItSettles(t *testing.T) {
	h := newInotifyHarness(t)
	p := filepath.Join(h.root, "upload.bin")

	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}

	chunk := make([]byte, 64*1024)
	for i := 0; i < 50; i++ {
		f.Write(chunk)
		time.Sleep(5 * time.Millisecond)
	}

	if n := h.scans("upload.bin"); n != 0 {
		t.Fatalf("file scanned %d times while still being written", n)
	}

	f.Close()
	waitFor(t, "scan after close", func() bool { return h.scans("upload.bin") >= 1 })
	time.Sleep(200 * time.Millisecond)

	if n := h.scans("upload.bin"); n != 1 {
		t.Fatalf("scans = %d, want exactly 1", n)
	}
}

func TestInotifyScansFileWhoseWriterNeverCloses(t *testing.T) {
	h := newInotifyHarness(t)

	f, err := os.Create(filepath.Join(h.root, "held.php"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	f.WriteString("<?php system($_GET[0]);")

	waitFor(t, "scan of a file that is still open", func() bool { return h.scans("held.php") >= 1 })
}

func TestInotifyScansHardLinkedFileThatNeverGetsAWriteEvent(t *testing.T) {
	h := newInotifyHarness(t)

	source := filepath.Join(t.TempDir(), "x.php")
	os.WriteFile(source, []byte("x"), 0o644)

	if err := os.Link(source, filepath.Join(h.root, "linked.php")); err != nil {
		t.Skipf("hard link unsupported: %v", err)
	}

	waitFor(t, "scan of a linked-in file", func() bool { return h.scans("linked.php") >= 1 })
}

func TestInotifyKeepsWatchingADirectoryRenamedInsideTheTree(t *testing.T) {
	h := newInotifyHarness(t)

	os.MkdirAll(filepath.Join(h.root, "a/sub"), 0o755)
	time.Sleep(150 * time.Millisecond)

	if err := os.Rename(filepath.Join(h.root, "a"), filepath.Join(h.root, "b")); err != nil {
		t.Fatal(err)
	}

	time.Sleep(250 * time.Millisecond)
	h.write(t, "b/sub/shell.php", "x")

	waitFor(t, "file in a renamed directory", func() bool { return h.scans("b/sub/shell.php") >= 1 })
}

func TestLostEventsAreRecoveredByARecheck(t *testing.T) {
	h := newInotifyHarness(t)

	h.mon.coal.mu.Lock()
	h.mon.coal.maxPending = 0 // every event is now lost, as when the queue is full
	h.mon.coal.mu.Unlock()

	h.write(t, "lost.php", "x")

	waitFor(t, "recheck scan of the lost file", func() bool { return h.scans("lost.php") >= 1 })
}

func TestInotifyScansRenamedInFile(t *testing.T) {
	h := newInotifyHarness(t)

	outside := filepath.Join(t.TempDir(), "x.php")
	os.WriteFile(outside, []byte("x"), 0o644)

	if err := os.Rename(outside, filepath.Join(h.root, "moved.php")); err != nil {
		t.Skipf("cross-device rename: %v", err)
	}

	waitFor(t, "scan of moved file", func() bool { return h.scans("moved.php") >= 1 })
}

func TestInotifyWatchesNewSubdirectoriesAndMovedInTrees(t *testing.T) {
	h := newInotifyHarness(t)

	h.write(t, "new/deep/a.php", "x")
	waitFor(t, "file in new directory", func() bool { return h.scans("new/deep/a.php") >= 1 })

	time.Sleep(100 * time.Millisecond)
	h.write(t, "new/deep/later.php", "y")
	waitFor(t, "file written after the directory was watched", func() bool { return h.scans("new/deep/later.php") >= 1 })

	staging := t.TempDir()
	os.MkdirAll(filepath.Join(staging, "kit/sub"), 0o755)
	os.WriteFile(filepath.Join(staging, "kit/sub/b.php"), []byte("x"), 0o644)

	if err := os.Rename(filepath.Join(staging, "kit"), filepath.Join(h.root, "kit")); err != nil {
		t.Skipf("cross-device rename: %v", err)
	}

	waitFor(t, "file inside a moved-in directory", func() bool { return h.scans("kit/sub/b.php") >= 1 })
}

func TestInotifyIgnoresExcludedDirectories(t *testing.T) {
	h := newInotifyHarness(t, "cache")
	os.MkdirAll(filepath.Join(h.root, "cache"), 0o755)
	time.Sleep(100 * time.Millisecond)

	h.write(t, "cache/skip.php", "x")
	h.write(t, "keep.php", "x")

	waitFor(t, "kept file", func() bool { return h.scans("keep.php") >= 1 })
	time.Sleep(150 * time.Millisecond)

	if n := h.scans("cache/skip.php"); n != 0 {
		t.Errorf("excluded file scanned %d times", n)
	}
}

func inotifyBytes(wd int32, mask uint32, name string) []byte {
	nameLen := 0
	if name != "" {
		nameLen = (len(name) + 1 + 15) &^ 15 // kernel pads names with NULs
	}

	b := make([]byte, inotifyEventHeader+nameLen)
	binary.NativeEndian.PutUint32(b[0:], uint32(wd))
	binary.NativeEndian.PutUint32(b[4:], mask)
	binary.NativeEndian.PutUint32(b[12:], uint32(nameLen))
	copy(b[inotifyEventHeader:], name)

	return b
}

func TestParseInotifyDecodesPaddedNamesAndFlags(t *testing.T) {
	buf := append(inotifyBytes(3, unix.IN_CLOSE_WRITE, "file.txt"), inotifyBytes(3, unix.IN_CREATE|unix.IN_ISDIR, "dir")...)
	buf = append(buf, inotifyBytes(-1, unix.IN_Q_OVERFLOW, "")...)

	got := parseInotify(buf)
	if len(got) != 3 {
		t.Fatalf("parsed %d events, want 3", len(got))
	}

	if got[0].name != "file.txt" || got[0].wd != 3 || got[0].isDir {
		t.Errorf("event 0 = %+v", got[0])
	}
	if got[1].name != "dir" || !got[1].isDir {
		t.Errorf("event 1 = %+v", got[1])
	}
	if got[2].wd != -1 || got[2].mask&unix.IN_Q_OVERFLOW == 0 {
		t.Errorf("event 2 = %+v", got[2])
	}

	if parseInotify(buf[:inotifyEventHeader+3]) == nil {
		t.Log("truncated buffer ignored")
	}
}

func TestRecheckScansOnlyFilesChangedSince(t *testing.T) {
	h := newInotifyHarness(t)

	h.write(t, "old.php", "x")
	time.Sleep(200 * time.Millisecond)

	since := time.Now()

	time.Sleep(50 * time.Millisecond)
	h.write(t, "recent.php", "x")
	time.Sleep(200 * time.Millisecond)

	baseOld, baseRecent := h.scans("old.php"), h.scans("recent.php")

	h.mon.recheckTree(context.Background(), since)

	waitFor(t, "recent file rescanned", func() bool { return h.scans("recent.php") > baseRecent })
	time.Sleep(150 * time.Millisecond)

	if h.scans("old.php") != baseOld {
		t.Error("a file unchanged since the lost events was rescanned")
	}
}

func TestInotifyIgnoresAnonymousTempFiles(t *testing.T) {
	h := newInotifyHarness(t)

	fd, err := unix.Open(h.root, unix.O_TMPFILE|unix.O_RDWR, 0o600)
	if err != nil {
		t.Skipf("O_TMPFILE not supported here: %v", err)
	}

	f := os.NewFile(uintptr(fd), "anon")
	defer f.Close()

	for range 20 {
		f.WriteString("tail output\n")
		time.Sleep(5 * time.Millisecond)
	}

	// The marker proves the watch was live while the anonymous file changed.
	h.write(t, "marker.php", "<?php echo 1;")
	waitFor(t, "scan of the marker", func() bool { return h.scans("marker.php") >= 1 })

	if n := h.mon.coal.events.Load(); n > 3 {
		t.Errorf("the coalescer saw %d events; the anonymous file's must not reach it", n)
	}
}

func (h *inotifyHarness) impl(t *testing.T) *inotifyMonitor {
	t.Helper()

	im, ok := h.mon.impl.(*inotifyMonitor)
	if !ok {
		t.Fatal("not the inotify backend")
	}

	return im
}

func TestInotifyInfoAndStatsFollowTheWatchedTree(t *testing.T) {
	h := newInotifyHarness(t)

	backend, dirs := h.mon.impl.Info()
	if backend != "inotify" || dirs != 1 {
		t.Fatalf("Info = %s, %d; want inotify, 1", backend, dirs)
	}

	os.MkdirAll(filepath.Join(h.root, "a", "b"), 0o755)
	waitFor(t, "watches for the new folders", func() bool { return h.mon.Stats().WatchedDirs == 3 })

	before := h.mon.Stats().Events

	h.write(t, "a/b/x.php", "x")
	waitFor(t, "scan", func() bool { return h.scans("a/b/x.php") == 1 })

	if st := h.mon.Stats(); st.Backend != "inotify" || st.Events <= before {
		t.Fatalf("Stats = %+v, events were not counted", st)
	}
}

func TestInotifyStopEndsTheLoopAndRefusesNewWatches(t *testing.T) {
	h := newInotifyHarness(t)
	im := h.impl(t)

	h.write(t, "a.php", "x")
	waitFor(t, "first scan", func() bool { return h.scans("a.php") == 1 })

	if err := h.mon.Stop(); err != nil {
		t.Fatal(err)
	}

	if err := im.addWatch(h.root); err == nil {
		t.Fatal("a stopped monitor accepted a new watch")
	}

	h.write(t, "b.php", "x")
	time.Sleep(300 * time.Millisecond)

	if n := h.scans("b.php"); n != 0 {
		t.Fatalf("file written after Stop scanned %d times", n)
	}
}

func TestInotifyAddWatchSkipsPathsThatCannotBeWatched(t *testing.T) {
	h := newInotifyHarness(t)
	im := h.impl(t)

	file := filepath.Join(h.root, "plain.txt")
	os.WriteFile(file, []byte("x"), 0o644)

	before := im.watchCount()

	for _, p := range []string{file, filepath.Join(h.root, "vanished")} {
		if err := im.addWatch(p); err != nil {
			t.Errorf("addWatch(%s) = %v, want the walk to go on", p, err)
		}
	}

	if im.watchCount() != before {
		t.Fatalf("watch count changed from %d to %d", before, im.watchCount())
	}
}

func TestInotifyRenameInsideTheTreeScansOnlyTheNewName(t *testing.T) {
	h := newInotifyHarness(t)
	im := h.impl(t)

	h.write(t, "a.php", "x")
	waitFor(t, "first scan", func() bool { return h.scans("a.php") == 1 })

	if err := os.Rename(filepath.Join(h.root, "a.php"), filepath.Join(h.root, "b.php")); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "scan under the new name", func() bool { return h.scans("b.php") == 1 })

	waitFor(t, "rename halves to pair up", func() bool {
		im.moveMu.Lock()
		defer im.moveMu.Unlock()

		return len(im.moves) == 0
	})

	if n := h.scans("a.php"); n != 1 {
		t.Fatalf("the old name was scanned again (%d)", n)
	}
}

func TestInotifyFileMovedOutLeavesAPendingMove(t *testing.T) {
	h := newInotifyHarness(t)
	im := h.impl(t)

	h.write(t, "a.php", "x")
	waitFor(t, "first scan", func() bool { return h.scans("a.php") == 1 })

	out := filepath.Join(t.TempDir(), "a.php")
	if err := os.Rename(filepath.Join(h.root, "a.php"), out); err != nil {
		t.Skipf("cross-device rename: %v", err)
	}

	pending := func() int {
		im.moveMu.Lock()
		defer im.moveMu.Unlock()

		return len(im.moves)
	}

	waitFor(t, "pending move", func() bool { return pending() == 1 })
}

func TestRememberMoveStaysBounded(t *testing.T) {
	im := &inotifyMonitor{moves: map[uint32]pendingMove{}}

	for i := range uint32(maxPendingMoves) {
		im.rememberMove(i, "/p")
	}

	im.rememberMove(maxPendingMoves, "/overflow")

	if _, ok := im.takeMove(maxPendingMoves); ok {
		t.Fatal("a full table of fresh moves accepted another")
	}

	if len(im.moves) != maxPendingMoves {
		t.Fatalf("table holds %d, want %d", len(im.moves), maxPendingMoves)
	}

	for c, m := range im.moves {
		m.at = time.Now().Add(-time.Minute)
		im.moves[c] = m
	}

	im.rememberMove(maxPendingMoves+1, "/fresh")

	if p, ok := im.takeMove(maxPendingMoves + 1); !ok || p != "/fresh" {
		t.Fatalf("take = %q, %v; stale entries must make room", p, ok)
	}

	if len(im.moves) != 0 {
		t.Fatalf("%d stale entries kept", len(im.moves))
	}
}

func TestInotifyDirectoryMovedOutIsNoLongerWatched(t *testing.T) {
	h := newInotifyHarness(t)

	os.MkdirAll(filepath.Join(h.root, "d", "sub"), 0o755)
	waitFor(t, "watches", func() bool { return h.mon.Stats().WatchedDirs == 3 })

	staging := filepath.Join(t.TempDir(), "d")
	if err := os.Rename(filepath.Join(h.root, "d"), staging); err != nil {
		t.Skipf("cross-device rename: %v", err)
	}

	waitFor(t, "watches dropped", func() bool { return h.mon.Stats().WatchedDirs == 1 })

	os.WriteFile(filepath.Join(staging, "sub", "x.php"), []byte("x"), 0o644)
	time.Sleep(300 * time.Millisecond)

	if h.mon.coal.events.Load() != 0 {
		t.Fatalf("events from a folder outside the tree reached the coalescer: %d", h.mon.coal.events.Load())
	}
}

func TestInotifyDispatchHandlesOverflowIgnoredAndMovedRoot(t *testing.T) {
	h := newInotifyHarness(t)
	im := h.impl(t)

	h.write(t, "a.php", "x")
	waitFor(t, "first scan", func() bool { return h.scans("a.php") == 1 })

	// An overflow reaching back past the write makes the recheck rescan it.
	im.dispatch(context.Background(), time.Now().Add(-time.Minute), []inotifyEvent{{wd: -1, mask: unix.IN_Q_OVERFLOW}})
	waitFor(t, "recheck after overflow", func() bool { return h.scans("a.php") == 2 })

	var rootWD int

	im.mu.Lock()
	for wd, dir := range im.wds {
		if dir == h.root {
			rootWD = wd
		}
	}
	im.mu.Unlock()

	// Events for unknown watches or without a name are dropped quietly.
	im.dispatch(context.Background(), time.Now(), []inotifyEvent{
		{wd: 9999, mask: unix.IN_CLOSE_WRITE, name: "x"},
		{wd: rootWD, mask: unix.IN_CLOSE_WRITE},
	})

	im.dispatch(context.Background(), time.Now(), []inotifyEvent{{wd: rootWD, mask: unix.IN_MOVE_SELF}})

	if im.watchCount() != 0 {
		t.Fatalf("a moved root kept %d watches", im.watchCount())
	}

	im.dispatch(context.Background(), time.Now(), []inotifyEvent{{wd: rootWD, mask: unix.IN_IGNORED}})
}
