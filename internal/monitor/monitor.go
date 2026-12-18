package monitor

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// ScanFunc is a function that scans a single file and returns the results and
// whether the file was quarantined. This abstraction decouples the monitor from
// the ScanCoordinator, allowing both local (monolithic) and remote (DBS client)
// scan implementations.
type ScanFunc func(ctx context.Context, filePath string) ([]*scanner.ScanResult, bool)

// Monitor monitors file system events and triggers scans.
// The concrete implementation is platform-specific:
//   - macOS: uses FSEvents (no file descriptor limits)
//   - Linux/Windows: uses fsnotify (inotify / ReadDirectoryChangesW)
type Monitor struct {
	cfg      *config.Config
	scanFunc ScanFunc
	notifier notifier.Notifier
	impl     monitorImpl
	workers  int
	queue    chan func()    // events waiting for a worker
	wg       sync.WaitGroup // tracks workers and notification goroutines
}

// eventQueueSize is how many events may wait for a worker before the platform
// event loop blocks. A burst (extracting an archive) must not stall that loop,
// or the kernel's own queue overflows and events are lost.
const eventQueueSize = 65536

// monitorImpl is the platform-specific monitor backend.
type monitorImpl interface {
	// Start begins the event loop. Blocks until ctx is cancelled.
	Start(ctx context.Context) error
	// Stop tears down the watcher and releases resources.
	Stop() error
}

// NewMonitor creates and initializes a new file system monitor.
// The scanFunc callback is invoked for each file event that requires scanning.
func NewMonitor(cfg *config.Config, scanFunc ScanFunc, n notifier.Notifier) (*Monitor, error) {
	m := &Monitor{
		cfg:      cfg,
		scanFunc: scanFunc,
		notifier: n,
		workers:  runtime.NumCPU() * 2,
		queue:    make(chan func(), eventQueueSize),
	}

	impl, err := newPlatformMonitor(m)
	if err != nil {
		return nil, fmt.Errorf("failed to create platform monitor: %w", err)
	}

	m.impl = impl
	return m, nil
}

// Start begins monitoring file system events and blocks until ctx is cancelled.
func (m *Monitor) Start(ctx context.Context) error {
	for i := 0; i < m.workers; i++ {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			for task := range m.queue {
				task()
			}
		}()
	}

	err := m.impl.Start(ctx)

	// The event loop has returned, so nothing enqueues anymore; workers drain
	// what is left and exit.
	close(m.queue)

	return err
}

// enqueue hands an event to the worker pool, blocking only when the queue is full.
func (m *Monitor) enqueue(ctx context.Context, task func()) {
	select {
	case m.queue <- task:
	case <-ctx.Done():
	}
}

// Stop stops the file system monitor.
func (m *Monitor) Stop() error {
	return m.impl.Stop()
}

// ignoredPath reports whether events for path must never trigger a scan:
// quarantine's own files, DBS scan temp files, and editor/tool artifacts.
func (m *Monitor) ignoredPath(path string) bool {
	if quarantine.IsQuarantineArtifact(path, m.cfg.Quarantine.Path) {
		return true
	}

	scanTmpDir := filepath.Join(m.cfg.App.BasePath, "tmp")
	if strings.HasPrefix(filepath.Base(path), "lmd-scan-") &&
		strings.HasPrefix(path, scanTmpDir+string(filepath.Separator)) {
		return true
	}

	return util.IsOrphanTempPath(path) || util.IsLockFilePath(path)
}

// scanAndNotify scans one file and notifies on every detection, quarantined or not.
func (m *Monitor) scanAndNotify(ctx context.Context, path string) {
	results, quarantined := m.scanFunc(ctx, path)
	if len(results) == 0 || m.notifier == nil {
		return
	}

	detection := notifier.Detection{FilePath: path, Signature: results[0].SignatureName, Quarantined: quarantined}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		if err := m.notifier.SendDetection(ctx, detection); err != nil {
			log.Error("Failed to send detection notification", "error", err)
		}
	}()
}

// scanNewTree scans the files already inside a directory that appeared whole
// (for example via mv), because the kernel emits no per-file events for them.
func (m *Monitor) scanNewTree(ctx context.Context, root string) {
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if err != nil {
			log.Debug("Skipping unreadable path in new directory", "path", p, "error", err)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if util.IsPathExcluded(p, m.cfg.Monitor.ExcludeDirs) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.Type().IsRegular() && !m.ignoredPath(p) {
			log.Info("Scanning file in new directory", "file", p)
			m.scanAndNotify(ctx, p)
		}

		return nil
	})

	if err != nil && ctx.Err() == nil {
		log.Warn("Failed to scan new directory", "path", root, "error", err)
	}
}
