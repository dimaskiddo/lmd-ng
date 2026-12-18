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

func newTestMonitor(cfg *config.Config, scan ScanFunc, n notifier.Notifier) *Monitor {
	return &Monitor{
		cfg:      cfg,
		scanFunc: scan,
		notifier: n,
		workers:  4,
		queue:    make(chan func(), eventQueueSize),
	}
}

func TestMonitorDrainsBurstWithoutBlockingEventLoop(t *testing.T) {
	var ran atomic.Int64
	m := newTestMonitor(&config.Config{}, nil, nil)

	const events = 5000
	m.impl = &fakeImpl{m: m, start: func(ctx context.Context, m *Monitor) error {
		for i := 0; i < events; i++ {
			m.enqueue(ctx, func() { time.Sleep(50 * time.Microsecond); ran.Add(1) })
		}
		<-ctx.Done()
		return nil
	}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Start(ctx) }()

	deadline := time.After(10 * time.Second)
	for ran.Load() < events {
		select {
		case <-deadline:
			t.Fatalf("only %d of %d events processed", ran.Load(), events)
		case <-time.After(10 * time.Millisecond):
		}
	}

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
	m := newTestMonitor(cfg, func(ctx context.Context, p string) ([]*scanner.ScanResult, bool) {
		mu.Lock()
		scanned = append(scanned, filepath.Base(p))
		mu.Unlock()
		return nil, false
	}, nil)

	m.scanNewTree(context.Background(), filepath.Join(root, "kit"))

	sort.Strings(scanned)
	if len(scanned) != 2 || scanned[0] != "a.php" || scanned[1] != "b.php" {
		t.Fatalf("scanned %v, want [a.php b.php] (excluded dir skipped)", scanned)
	}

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
	m := newTestMonitor(&config.Config{}, func(ctx context.Context, p string) ([]*scanner.ScanResult, bool) {
		return []*scanner.ScanResult{{SignatureName: "Sig.X"}}, p == "/quarantined"
	}, rec)

	m.scanAndNotify(context.Background(), "/quarantined")
	m.scanAndNotify(context.Background(), "/kept")
	m.wg.Wait()

	if len(rec.got) != 2 {
		t.Fatalf("got %d notifications, want 2", len(rec.got))
	}

	byPath := map[string]bool{}
	for _, d := range rec.got {
		byPath[d.FilePath] = d.Quarantined
	}
	if !byPath["/quarantined"] || byPath["/kept"] {
		t.Fatalf("quarantine state wrong: %v", byPath)
	}
}
