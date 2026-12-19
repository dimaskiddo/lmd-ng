package monitor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/throttle"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// ScanFunc scans one file and returns the results and what was done to the file.
type ScanFunc func(ctx context.Context, filePath string) ([]*scanner.ScanResult, scanner.Action)

// Monitor turns file system events into scans. Events go through a coalescer,
// so a file is scanned once, after it stops changing. The backend is inotify on
// Linux (fsnotify as fallback), FSEvents on macOS and fsnotify on Windows.
type Monitor struct {
	cfg      *config.Config
	scanFunc ScanFunc
	notifier notifier.Notifier
	impl     monitorImpl
	workers  int
	coal     *coalescer
	gate     *throttle.Gate
	burst    *burstDetector
	dirTasks chan func()    // directory events (watch + scan of a moved-in tree)
	wg       sync.WaitGroup // tracks workers and notification goroutines

	dirMu     sync.RWMutex // guards closing dirTasks against late senders
	dirClosed bool

	// rewatch re-adds watches below a root; only backends that need it set it.
	rewatch func(root string) error

	recheckFrom  atomic.Int64 // earliest unchecked time, unix nano; 0 when none
	recheckArmed atomic.Bool
	lastRecheck  atomic.Int64
}

const (
	// dirTaskQueueSize is how many directory events may wait for the single
	// directory worker.
	dirTaskQueueSize = 1024

	// realtimeMaxDelay caps how long the load throttle may hold one real-time
	// scan: protection must not fall behind a busy machine.
	realtimeMaxDelay = time.Second

	// recheckInterval limits how often lost events may trigger a tree walk.
	recheckInterval = time.Minute

	// recheckSlack widens a recheck window to cover the event that was lost.
	recheckSlack = 5 * time.Second

	// notifyTimeout bounds one notification, so shutdown never waits long on a
	// slow channel.
	notifyTimeout = 30 * time.Second
)

// monitorImpl is the platform-specific monitor backend.
type monitorImpl interface {
	// Start begins the event loop. Blocks until ctx is cancelled.
	Start(ctx context.Context) error
	// Stop tears down the watcher and releases resources.
	Stop() error
	// Info names the backend and how many directories it watches.
	Info() (backend string, watchedDirs int)
}

// Stats is a snapshot of what the monitor is doing.
type Stats struct {
	Backend     string
	WatchedDirs int
	Events      int64 // file events received
	Scans       int64 // files handed to the scanner
	Dropped     int64 // events lost because too many files were waiting
	Queued      int   // files waiting for, or in, a scan
}

// Stats returns the current counters.
func (m *Monitor) Stats() Stats {
	backend, dirs := m.impl.Info()

	return Stats{
		Backend:     backend,
		WatchedDirs: dirs,
		Events:      m.coal.events.Load(),
		Scans:       m.coal.scanned.Load(),
		Dropped:     m.coal.dropped.Load(),
		Queued:      m.coal.depth(),
	}
}

// NewMonitor creates and initializes a new file system monitor.
// The scanFunc callback is invoked for each file that needs scanning.
func NewMonitor(cfg *config.Config, scanFunc ScanFunc, n notifier.Notifier) (*Monitor, error) {
	settle, err := time.ParseDuration(cfg.Monitor.SettleTime)
	if err != nil {
		return nil, fmt.Errorf("invalid monitor.settle_time: %w", err)
	}

	maxWait, err := time.ParseDuration(cfg.Monitor.MaxWait)
	if err != nil {
		return nil, fmt.Errorf("invalid monitor.max_wait: %w", err)
	}

	m := &Monitor{
		cfg:      cfg,
		scanFunc: scanFunc,
		notifier: n,
		workers:  cmp.Or(cfg.Monitor.Workers, cfg.Scanner.ConcurrencyLimit, 1),
		coal:     newCoalescer(settle, maxWait, cfg.Monitor.MaxPending),
		gate:     throttle.New(cfg.Scanner.MaxLoad),
		dirTasks: make(chan func(), dirTaskQueueSize),
	}

	m.burst = newBurstDetector(cfg.Monitor.BurstDetection, m.onBurst)
	m.burst.extra = allowedBurstPaths(cfg)

	impl, err := newPlatformMonitor(m)
	if err != nil {
		return nil, fmt.Errorf("failed to create platform monitor: %w", err)
	}

	m.impl = impl
	return m, nil
}

// Start begins monitoring file system events and blocks until ctx is cancelled.
func (m *Monitor) Start(ctx context.Context) error {
	m.startWorkers(ctx)

	err := m.impl.Start(ctx)

	// The event loop has returned, so nothing is added anymore; workers drain
	// what is left and exit.
	m.coal.close()

	m.dirMu.Lock()
	m.dirClosed = true
	close(m.dirTasks)
	m.dirMu.Unlock()

	return err
}

func (m *Monitor) startWorkers(ctx context.Context) {
	for i := 0; i < m.workers; i++ {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.coal.run(func(path string) { m.processPath(ctx, path) })
		}()
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for task := range m.dirTasks {
			task()
		}
	}()
}

// event schedules the path of a file system event. A full coalescer loses the
// event, so a later re-check picks the file up.
func (m *Monitor) event(ctx context.Context, path string) {
	if isAnonTemp(path) {
		return
	}

	log.Debug("File system event", "file", path)

	if !m.coal.touch(path) && ctx.Err() == nil {
		m.requestRecheck(ctx, time.Now().Add(-recheckSlack))
	}
}

// isAnonTemp reports an event for an O_TMPFILE inode (a pager, tail or tmpfile()
// buffer). The kernel names it "#<inode>" but gives it no directory entry, so
// it can never be opened again; a real file with such a name still exists.
func isAnonTemp(path string) bool {
	name := filepath.Base(path)
	if len(name) < 2 || name[0] != '#' || strings.TrimFunc(name[1:], func(r rune) bool { return r >= '0' && r <= '9' }) != "" {
		return false
	}

	_, err := os.Lstat(path)

	return errors.Is(err, fs.ErrNotExist)
}

// enqueueDir hands directory work to the directory worker.
func (m *Monitor) enqueueDir(ctx context.Context, task func()) {
	m.dirMu.RLock()
	defer m.dirMu.RUnlock()

	if m.dirClosed {
		return
	}

	select {
	case m.dirTasks <- task:
	case <-ctx.Done():
	}
}

// overflowLookback is how far back a recheck reaches after an overflow, which
// the backends do not say when it happened.
const overflowLookback = time.Minute

// Recheck asks for a walk of the watched paths for files changed since the
// given time. RTP calls it for files it could not scan while DBS was down.
func (m *Monitor) Recheck(ctx context.Context, since time.Time) { m.requestRecheck(ctx, since) }

// requestRecheck asks for a walk of the watched paths for files changed since
// the given time, after events were lost. Requests merge, and at most one walk
// runs per recheckInterval; the earliest time wins.
func (m *Monitor) requestRecheck(ctx context.Context, since time.Time) {
	ns := since.UnixNano()

	for {
		cur := m.recheckFrom.Load()
		if cur != 0 && cur <= ns || m.recheckFrom.CompareAndSwap(cur, ns) {
			break
		}
	}

	if !m.recheckArmed.CompareAndSwap(false, true) {
		return
	}

	wait := max(0, recheckInterval-time.Since(time.Unix(0, m.lastRecheck.Load())))

	time.AfterFunc(wait, func() {
		m.recheckArmed.Store(false)

		if ctx.Err() != nil {
			return
		}

		m.lastRecheck.Store(time.Now().UnixNano())

		// An earlier timer may already have taken the request; zero is not "since 1970".
		ns := m.recheckFrom.Swap(0)
		if ns == 0 {
			return
		}

		from := time.Unix(0, ns)

		log.Warn("File system events were lost, re-checking watched paths", "since", from.Format(time.RFC3339))
		m.enqueueDir(ctx, func() { m.recheckTree(ctx, from) })
	})
}

// recheckTree re-adds watches where the backend needs it and scans files
// changed since the given time.
func (m *Monitor) recheckTree(ctx context.Context, since time.Time) {
	for _, root := range m.cfg.Monitor.Paths {
		if m.rewatch != nil {
			if err := m.rewatch(root); err != nil {
				log.Error("Failed to re-add path to monitor", "path", root, "error", err)
			}
		}

		m.scanTree(ctx, resolveRoot(root), since)
	}
}

// watchRoots adds every configured path with add, logging the ones that fail.
func (m *Monitor) watchRoots(add func(root string) error) {
	for _, path := range m.cfg.Monitor.Paths {
		if err := add(path); err != nil {
			log.Error("Failed to add path to monitor", "path", path, "error", err)
		}
	}
}

// logRoots names the monitored paths when a backend starts.
func (m *Monitor) logRoots() {
	for _, p := range m.cfg.Monitor.Paths {
		log.Info("Monitoring directory", "path", p)
	}
}

// watchNewDir watches a directory that appeared, then scans what is already in
// it (mv and archive extraction create files before the watch exists).
func (m *Monitor) watchNewDir(ctx context.Context, path string, add func(dir string) error) {
	log.Debug("New directory, adding to monitor", "path", path)

	if err := add(path); err != nil {
		log.Error("Failed to add new directory to monitor", "path", path, "error", err)
	}

	m.scanTree(ctx, path, time.Time{})
}

// processPath scans one settled path.
func (m *Monitor) processPath(ctx context.Context, path string) {
	if ctx.Err() != nil {
		return
	}

	if _, err := os.Lstat(path); err != nil {
		return
	}

	m.burst.observe(path)

	m.gate.WaitUpTo(ctx, realtimeMaxDelay)
	m.scanAndNotify(ctx, path)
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

	if strings.HasPrefix(filepath.Base(path), config.ScanTempPrefix) &&
		strings.HasPrefix(path, m.cfg.ScanTempDir()+string(filepath.Separator)) {
		return true
	}

	return util.IsLockFilePath(path)
}

// onBurst reports many documents changing in an unusual way at once.
func (m *Monitor) onBurst(a BurstAlert) {
	logAlert(a)

	if m.cfg.Monitor.BurstDetection.Mode != "notify" || m.notifier == nil {
		return
	}

	d := notifier.Detection{FilePath: a.Root, Burst: a.Kind, Count: a.Count, Samples: a.Samples}

	m.wg.Add(1)

	go func() {
		defer m.wg.Done()

		ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
		defer cancel()

		if err := m.notifier.SendDetection(ctx, d); err != nil {
			log.Error("Failed to send notification", "error", err)
		}
	}()
}

// scanAndNotify scans one file and notifies on every detection, quarantined or not.
func (m *Monitor) scanAndNotify(ctx context.Context, path string) {
	results, action := m.scanFunc(ctx, path)
	if len(results) == 0 || m.notifier == nil {
		return
	}

	detection := scanner.NewDetection(path, results, action)

	// The alert for the last detections must survive a shutdown.
	notifyCtx := context.WithoutCancel(ctx)

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()

		ctx, cancel := context.WithTimeout(notifyCtx, notifyTimeout)
		defer cancel()

		if err := m.notifier.SendDetection(ctx, detection); err != nil {
			log.Error("Failed to send detection notification", "error", err)
		}
	}()
}

// walkDirs calls add for root and every directory below it, skipping excluded
// and unreadable ones. A failing add aborts the walk.
func (m *Monitor) walkDirs(root string, add func(dir string) error) error {
	return filepath.WalkDir(resolveRoot(root), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				log.Warn("Permission denied when accessing path", "path", p, "error", err)
			} else {
				log.Warn("Error walking path, skipping", "path", p, "error", err)
			}

			return filepath.SkipDir
		}

		if util.IsPathExcluded(p, m.cfg.Monitor.ExcludeDirs) {
			if d.IsDir() {
				return filepath.SkipDir
			}

			return nil
		}

		if !d.IsDir() {
			return nil
		}

		abs, err := filepath.Abs(p)
		if err != nil {
			log.Warn("Failed to get absolute path, skipping", "path", p, "error", err)
			return nil
		}

		return add(abs)
	})
}

// InScope reports whether path lies under a watched folder and outside the
// exclusions. A symlink moved into a watched folder can point anywhere, and the
// event names the link: RTP asks again for the file the link leads to.
func (m *Monitor) InScope(path string) bool {
	if m.ignoredPath(path) || util.IsPathExcluded(path, m.cfg.Monitor.ExcludeDirs) {
		return false
	}

	for _, root := range m.cfg.Monitor.Paths {
		if util.HasPathPrefix(path, resolveRoot(root)) {
			return true
		}
	}

	return false
}

// resolveRoot follows symlinks in a configured path, as the watchers do.
func resolveRoot(root string) string {
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		return resolved
	}

	return root
}

// changedSince reports whether a file changed after since. ctime is used where
// there is one, because mv and tar -x keep the old mtime.
func changedSince(d fs.DirEntry, since time.Time) bool {
	info, err := d.Info()
	if err != nil {
		return false
	}

	if key, ok := scanner.KeyOf(info); ok {
		return key.CtimeNs > since.UnixNano()
	}

	return info.ModTime().After(since)
}

// scanTree schedules the regular files under root, only those changed since
// the given time unless it is zero. It covers directories that appeared whole
// (the kernel emits no per-file events for them) and files missed after lost
// events.
func (m *Monitor) scanTree(ctx context.Context, root string, since time.Time) {
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if err != nil {
			log.Debug("Skipping unreadable path while scanning a tree", "path", p, "error", err)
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

		if d.Type().IsRegular() && !m.ignoredPath(p) && (since.IsZero() || changedSince(d, since)) {
			// A full coalescer applies backpressure: scan inline instead of dropping.
			if !m.coal.touch(p) {
				m.processPath(ctx, p)
			}
		}

		return nil
	})

	if err != nil && ctx.Err() == nil {
		log.Warn("Failed to scan a directory tree", "path", root, "error", err)
	}
}
