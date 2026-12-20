package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

type fakeImpl struct {
	start func(ctx context.Context, m *Monitor) error
	m     *Monitor
}

func (f *fakeImpl) Start(ctx context.Context) error { return f.start(ctx, f.m) }
func (f *fakeImpl) Stop() error                     { return nil }
func (f *fakeImpl) Info() (string, int)             { return "fake", 0 }

func newTestMonitor(cfg *config.Config, scan ScanFunc, n notifier.Notifier) *Monitor {
	return &Monitor{
		cfg:      cfg,
		scanFunc: scan,
		notifier: n,
		workers:  4,
		coal:     newCoalescer(20*time.Millisecond, time.Second, 1000),
		dirTasks: make(chan func(), dirTaskQueueSize),
	}
}

func TestMonitorScansSettledFilesOnceAndStopsCleanly(t *testing.T) {
	var scans atomic.Int64
	m := newTestMonitor(&config.Config{}, func(ctx context.Context, p string) ([]*scanner.ScanResult, scanner.Action) {
		scans.Add(1)
		return nil, scanner.ActionNone
	}, nil)

	dir := t.TempDir()
	files := make([]string, 200)
	for i := range files {
		files[i] = filepath.Join(dir, "f"+string(rune('a'+i%26))+string(rune('a'+i/26)))
		os.WriteFile(files[i], []byte("x"), 0o644)
	}

	m.impl = &fakeImpl{m: m, start: func(ctx context.Context, m *Monitor) error {
		for burst := 0; burst < 5; burst++ {
			for _, f := range files {
				m.coal.touch(f)
			}
		}
		<-ctx.Done()
		return nil
	}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Start(ctx) }()

	deadline := time.After(10 * time.Second)
	for scans.Load() < int64(len(files)) {
		select {
		case <-deadline:
			t.Fatalf("only %d of %d files scanned", scans.Load(), len(files))
		case <-time.After(10 * time.Millisecond):
		}
	}

	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	waited := make(chan struct{})
	go func() { m.wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(3 * time.Second):
		t.Fatal("workers did not exit after the event loop returned")
	}

	if got := scans.Load(); got != int64(len(files)) {
		t.Errorf("scanned %d times for %d files touched 5 times each; events must coalesce", got, len(files))
	}
}

func TestScanNewTreeScansFilesInMovedInDirectory(t *testing.T) {
	root := t.TempDir()
	quarantineDir := filepath.Join(root, "quarantine")
	excluded := filepath.Join(root, "kit", "cache")

	for _, f := range []string{"kit/a.php", "kit/sub/b.php", "kit/cache/c.php", "quarantine/q.quarantined"} {
		p := filepath.Join(root, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}

	cfg := &config.Config{}
	cfg.App.BasePath = root
	cfg.Quarantine.Path = quarantineDir
	cfg.Monitor.ExcludeDirs = []string{excluded}

	var mu sync.Mutex
	var scanned []string
	m := newTestMonitor(cfg, func(ctx context.Context, p string) ([]*scanner.ScanResult, scanner.Action) {
		mu.Lock()
		scanned = append(scanned, filepath.Base(p))
		mu.Unlock()
		return nil, scanner.ActionNone
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.startWorkers(ctx)

	m.scanTree(ctx, filepath.Join(root, "kit"), time.Time{})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(scanned)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	sort.Strings(scanned)
	if len(scanned) != 2 || scanned[0] != "a.php" || scanned[1] != "b.php" {
		t.Fatalf("scanned %v, want [a.php b.php] (excluded dir skipped)", scanned)
	}
	mu.Unlock()

	if !m.ignoredPath(filepath.Join(quarantineDir, "q.quarantined")) {
		t.Error("files inside the quarantine directory must be ignored")
	}
	if m.ignoredPath(filepath.Join(root, "kit", "evil.quarantined")) {
		t.Error("a *.quarantined name outside the quarantine directory must still be scanned")
	}
}

type recorder struct {
	mu  sync.Mutex
	got []notifier.Detection
}

func (r *recorder) SendDetection(_ context.Context, d notifier.Detection) error {
	r.mu.Lock()
	r.got = append(r.got, d)
	r.mu.Unlock()
	return nil
}

func TestScanAndNotifyReportsUnquarantinedDetections(t *testing.T) {
	rec := &recorder{}
	m := newTestMonitor(&config.Config{}, func(ctx context.Context, p string) ([]*scanner.ScanResult, scanner.Action) {
		action := scanner.ActionNone

		switch p {
		case "/quarantined":
			action = scanner.ActionQuarantined
		case "/cleaned":
			action = scanner.ActionCleaned
		}

		return []*scanner.ScanResult{{SignatureName: "Sig.X"}}, action
	}, rec)

	for _, p := range []string{"/quarantined", "/cleaned", "/kept"} {
		m.scanAndNotify(context.Background(), p)
	}

	m.wg.Wait()

	if len(rec.got) != 3 {
		t.Fatalf("got %d notifications, want 3", len(rec.got))
	}

	type state struct{ quarantined, cleaned bool }

	byPath := map[string]state{}
	for _, d := range rec.got {
		byPath[d.FilePath] = state{d.Quarantined, d.Cleaned}
	}

	want := map[string]state{"/quarantined": {true, false}, "/cleaned": {false, true}, "/kept": {}}
	for p, w := range want {
		if byPath[p] != w {
			t.Fatalf("%s: got %+v, want %+v", p, byPath[p], w)
		}
	}
}

func TestInScopeFollowsWatchedFoldersAndExclusions(t *testing.T) {
	root := t.TempDir()
	watched, skipped := filepath.Join(root, "www"), filepath.Join(root, "www", "cache")

	cfg := &config.Config{}
	cfg.App.BasePath = root
	cfg.Monitor.Paths = []string{watched}
	cfg.Monitor.ExcludeDirs = []string{skipped}

	m := newTestMonitor(cfg, nil, nil)

	for path, want := range map[string]bool{
		filepath.Join(watched, "a.php"):  true,
		filepath.Join(skipped, "b.php"):  false,
		filepath.Join(root, "other.php"): false,
		"/etc/shadow":                    false,
		filepath.Join(root, "wwwx", "c"): false,
	} {
		if got := m.InScope(path); got != want {
			t.Errorf("InScope(%s) = %v, want %v", path, got, want)
		}
	}
}

func TestEventDropsAnonymousTempButKeepsRealHashNamedFile(t *testing.T) {
	m := newTestMonitor(&config.Config{}, nil, nil)
	dir := t.TempDir()

	m.event(context.Background(), filepath.Join(dir, "#32117"))

	if n := m.coal.events.Load(); n != 0 {
		t.Fatalf("a #<number> name with no file behind it reached the coalescer (%d events)", n)
	}

	real := filepath.Join(dir, "#32117")
	if err := os.WriteFile(real, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	m.event(context.Background(), real)

	if n := m.coal.events.Load(); n != 1 {
		t.Fatalf("a real file named #32117 must still be scanned, got %d events", n)
	}

	m.event(context.Background(), filepath.Join(dir, "#notes"))

	if n := m.coal.events.Load(); n != 2 {
		t.Fatalf("a missing file with another # name is not an O_TMPFILE name, got %d events", n)
	}
}

// runWorkers starts the scan and directory workers and stops them again when
// the test ends.
func runWorkers(t *testing.T, m *Monitor) context.Context {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	m.startWorkers(ctx)

	t.Cleanup(func() {
		cancel()
		m.coal.close()

		m.dirMu.Lock()
		m.dirClosed = true
		close(m.dirTasks)
		m.dirMu.Unlock()

		m.wg.Wait()
	})

	return ctx
}

// scanRecorder records scanned paths.
type scanRecorder struct {
	mu    sync.Mutex
	paths map[string]int
}

func newScanRecorder() *scanRecorder { return &scanRecorder{paths: map[string]int{}} }

func (r *scanRecorder) scan(_ context.Context, p string) ([]*scanner.ScanResult, scanner.Action) {
	r.mu.Lock()
	r.paths[p]++
	r.mu.Unlock()

	return nil, scanner.ActionNone
}

func (r *scanRecorder) count(p string) int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.paths[p]
}

func (r *scanRecorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.paths)
}

func TestNewMonitorRejectsBadDurations(t *testing.T) {
	good := func() *config.Config {
		cfg := &config.Config{}
		cfg.Monitor.SettleTime = "1s"
		cfg.Monitor.MaxWait = "5s"
		cfg.Monitor.MaxPending = 10

		return cfg
	}

	cfg := good()
	cfg.Monitor.SettleTime = "soon"

	if _, err := NewMonitor(cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "settle_time") {
		t.Errorf("err = %v, want settle_time named", err)
	}

	cfg = good()
	cfg.Monitor.MaxWait = ""

	if _, err := NewMonitor(cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "max_wait") {
		t.Errorf("err = %v, want max_wait named", err)
	}
}

func TestStatsCountsEventsDropsAndQueuedFiles(t *testing.T) {
	m := newTestMonitor(&config.Config{}, nil, nil)
	m.coal = newCoalescer(time.Hour, time.Hour, 1)
	m.impl = &fakeImpl{m: m}
	t.Cleanup(m.coal.close)

	m.coal.touch("/a")
	m.coal.touch("/a")
	m.coal.touch("/b")

	got := m.Stats()
	want := Stats{Backend: "fake", WatchedDirs: 0, Events: 3, Dropped: 1, Queued: 1}

	if got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}
}

func TestOnBurstNotifiesOnlyInNotifyMode(t *testing.T) {
	alert := BurstAlert{Count: 80, Dirs: 9, Root: "/srv/docs", Samples: []string{"/srv/docs/a.doc"}, Kind: "content"}

	for _, c := range []struct {
		name     string
		mode     string
		notifier bool
		want     int
	}{
		{"notify", "notify", true, 1},
		{"log only", "log", true, 0},
		{"no notifier", "notify", false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Monitor.BurstDetection.Mode = c.mode

			rec := &recorder{}

			var n notifier.Notifier
			if c.notifier {
				n = rec
			}

			m := newTestMonitor(cfg, nil, n)
			m.onBurst(alert)
			m.wg.Wait()

			if len(rec.got) != c.want {
				t.Fatalf("got %d notifications, want %d", len(rec.got), c.want)
			}

			if c.want == 1 {
				d := rec.got[0]
				if d.FilePath != "/srv/docs" || d.Burst != "content" || d.Count != 80 || len(d.Samples) != 1 {
					t.Fatalf("detection = %+v", d)
				}
			}
		})
	}
}

func TestRecheckScansFilesChangedSinceEvenWhenRewatchFails(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.App.BasePath = filepath.Join(root, ".base")
	cfg.Monitor.Paths = []string{root}

	rec := newScanRecorder()
	m := newTestMonitor(cfg, rec.scan, nil)

	var rewatched atomic.Value
	m.rewatch = func(r string) error {
		rewatched.Store(r)
		return errors.New("watch limit")
	}

	ctx := runWorkers(t, m)

	oldFile, newFile := filepath.Join(root, "old.php"), filepath.Join(root, "new.php")
	os.WriteFile(oldFile, []byte("x"), 0o644)
	time.Sleep(50 * time.Millisecond)

	since := time.Now()

	time.Sleep(50 * time.Millisecond)
	os.WriteFile(newFile, []byte("x"), 0o644)

	m.Recheck(ctx, since)

	waitFor(t, "rescan of the changed file", func() bool { return rec.count(newFile) == 1 })
	time.Sleep(100 * time.Millisecond)

	if rec.count(oldFile) != 0 {
		t.Error("a file unchanged since the given time was rescanned")
	}

	if got, _ := rewatched.Load().(string); got != root {
		t.Errorf("rewatch called with %q, want %q", got, root)
	}
}

func TestWalkDirsVisitsFoldersSkipsExcludedAndUnreadable(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, d := range []string{"a/b", "cache/deep", "locked"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}

	os.WriteFile(filepath.Join(root, "a", "file.txt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "locked", "secret"), []byte("x"), 0o644)

	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { os.Chmod(filepath.Join(root, "locked"), 0o755) })

	cfg := &config.Config{}
	cfg.App.BasePath = root
	cfg.Monitor.ExcludeDirs = []string{filepath.Join(root, "cache")}
	m := newTestMonitor(cfg, nil, nil)

	var got []string

	if err := m.walkDirs(root, func(dir string) error {
		got = append(got, dir)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	sort.Strings(got)

	want := []string{root, filepath.Join(root, "a"), filepath.Join(root, "a", "b"), filepath.Join(root, "locked")}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("visited %v, want %v", got, want)
	}

	boom := errors.New("watch failed")

	if err := m.walkDirs(root, func(string) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("a failing add must abort the walk, got %v", err)
	}

	if err := m.walkDirs(filepath.Join(root, "missing"), func(string) error { return boom }); err != nil {
		t.Fatalf("a missing root is skipped, got %v", err)
	}
}

func TestScanTreeSkipsUnreadableFoldersAndScansInlineWhenFull(t *testing.T) {
	root := t.TempDir()

	for _, f := range []string{"a.php", "sub/b.php", "locked/c.php"} {
		p := filepath.Join(root, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}

	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { os.Chmod(filepath.Join(root, "locked"), 0o755) })

	cfg := &config.Config{}
	cfg.App.BasePath = filepath.Join(root, ".base")

	rec := newScanRecorder()
	m := newTestMonitor(cfg, rec.scan, nil)
	m.coal = newCoalescer(time.Hour, time.Hour, 0)

	m.scanTree(context.Background(), root, time.Time{})

	if rec.total() != 2 || rec.count(filepath.Join(root, "a.php")) != 1 || rec.count(filepath.Join(root, "sub", "b.php")) != 1 {
		t.Fatalf("scanned %v, want a.php and sub/b.php scanned inline with a full coalescer", rec.paths)
	}
}

func TestScanTreeStopsWhenCancelled(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.php"), []byte("x"), 0o644)

	rec := newScanRecorder()
	m := newTestMonitor(&config.Config{}, rec.scan, nil)
	m.coal = newCoalescer(time.Hour, time.Hour, 0)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	m.scanTree(ctx, root, time.Time{})

	if rec.total() != 0 {
		t.Fatalf("scanned %v after cancel", rec.paths)
	}
}

func TestProcessPathSkipsMissingFilesAndCancelledContext(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "a.php")
	os.WriteFile(present, []byte("x"), 0o644)

	rec := newScanRecorder()
	m := newTestMonitor(&config.Config{}, rec.scan, nil)

	m.processPath(context.Background(), filepath.Join(dir, "gone.php"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.processPath(ctx, present)

	if rec.total() != 0 {
		t.Fatalf("scanned %v", rec.paths)
	}

	m.processPath(context.Background(), present)

	if rec.count(present) != 1 {
		t.Fatal("an existing file was not scanned")
	}
}

func TestWatchRootsContinuesPastAFailingPath(t *testing.T) {
	cfg := &config.Config{}
	cfg.Monitor.Paths = []string{"/one", "/two", "/three"}
	m := newTestMonitor(cfg, nil, nil)

	var tried []string

	m.watchRoots(func(root string) error {
		tried = append(tried, root)

		if root == "/one" {
			return errors.New("no such folder")
		}

		return nil
	})

	if strings.Join(tried, ",") != "/one,/two,/three" {
		t.Fatalf("tried %v, want every configured path", tried)
	}
}

func TestWatchNewDirStillScansWhenTheWatchFails(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "new", "a.php")
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(file, []byte("x"), 0o644)

	cfg := &config.Config{}
	cfg.App.BasePath = filepath.Join(root, ".base")

	rec := newScanRecorder()
	m := newTestMonitor(cfg, rec.scan, nil)
	m.coal = newCoalescer(time.Hour, time.Hour, 0)

	m.watchNewDir(context.Background(), filepath.Dir(file), func(string) error { return errors.New("watch limit") })

	if rec.count(file) != 1 {
		t.Fatalf("files in a directory that could not be watched must still be scanned, got %v", rec.paths)
	}
}
