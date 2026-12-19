package monitor

import (
	"context"
	"os"
	"path/filepath"
	"sort"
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
