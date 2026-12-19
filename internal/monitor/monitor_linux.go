//go:build linux

package monitor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// dirMask is what each watched directory reports. IN_CLOSE_WRITE fires once
// when a writer is done and IN_MOVED_TO covers atomic renames into place.
// IN_MODIFY covers writers that never close the file: the coalescer turns a run
// of them into one scan after the file settles, or after max_wait.
const dirMask = unix.IN_CLOSE_WRITE | unix.IN_MODIFY | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_CREATE | unix.IN_MOVE_SELF | unix.IN_ONLYDIR

const inotifyEventHeader = unix.SizeofInotifyEvent

type inotifyMonitor struct {
	parent *Monitor
	file   *os.File
	fd     int // raw descriptor; file.Fd() would switch the file to blocking mode
	closed atomic.Bool

	roots map[string]struct{} // resolved configured paths

	mu  sync.Mutex
	wds map[int]string // watch descriptor -> directory

	moveMu sync.Mutex
	moves  map[uint32]pendingMove // MOVED_FROM waiting for its MOVED_TO

	limitHinted atomic.Bool
	lastEvent   atomic.Int64 // unix nano of the last event batch
	closeOnce   sync.Once
}

// newPlatformMonitor prefers the native inotify backend and falls back to
// fsnotify when inotify cannot be set up.
func newPlatformMonitor(m *Monitor) (monitorImpl, error) {
	im, err := newInotifyMonitor(m)
	if err != nil {
		log.Warn("Native inotify backend unavailable, using fsnotify", "error", err)
		return newFsnotifyMonitor(m)
	}

	return im, nil
}

func newInotifyMonitor(m *Monitor) (*inotifyMonitor, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}

	im := &inotifyMonitor{
		parent: m,
		file:   os.NewFile(uintptr(fd), "inotify"),
		fd:     fd,
		roots:  make(map[string]struct{}),
		wds:    make(map[int]string),
		moves:  make(map[uint32]pendingMove),
	}

	for _, path := range m.cfg.Monitor.Paths {
		if abs, err := filepath.Abs(resolveRoot(path)); err == nil {
			im.roots[abs] = struct{}{}
		}
	}

	m.rewatch = im.addRecursive
	m.watchRoots(im.addRecursive)

	return im, nil
}

// addRecursive watches path and every directory below it.
func (im *inotifyMonitor) addRecursive(path string) error {
	return im.parent.walkDirs(path, im.addWatch)
}

func (im *inotifyMonitor) addWatch(dir string) error {
	if im.closed.Load() {
		return errors.New("monitor stopped")
	}

	wd, err := unix.InotifyAddWatch(im.fd, dir, dirMask)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOSPC):
			if im.limitHinted.CompareAndSwap(false, true) {
				log.Error("Too many directories to watch: the inotify watch limit is reached. "+
					"Real-time protection will miss part of the tree. Raise it with: sysctl fs.inotify.max_user_watches=524288",
					"path", dir)
			}

			return nil

		case errors.Is(err, unix.ENOENT):
			return nil // removed while walking

		default:
			log.Warn("Failed to watch directory, continuing", "path", dir, "error", err)
			return nil
		}
	}

	im.mu.Lock()
	im.wds[wd] = dir
	im.mu.Unlock()

	log.Debug("Monitoring directory", "path", dir, "backend", "inotify")

	return nil
}

// dropTree forgets the watches under dir (a moved or deleted directory), so
// their stale paths cannot produce events.
func (im *inotifyMonitor) dropTree(dir string) {
	prefix := dir + string(filepath.Separator)

	im.mu.Lock()
	defer im.mu.Unlock()

	for wd, d := range im.wds {
		if d == dir || strings.HasPrefix(d, prefix) {
			unix.InotifyRmWatch(im.fd, uint32(wd))
			delete(im.wds, wd)
		}
	}
}

func (im *inotifyMonitor) watchCount() int {
	im.mu.Lock()
	defer im.mu.Unlock()

	return len(im.wds)
}

// inotifyEvent is one decoded kernel event.
type inotifyEvent struct {
	wd     int
	mask   uint32
	cookie uint32
	name   string
	isDir  bool
}

// parseInotify decodes a read buffer into events.
func parseInotify(buf []byte) []inotifyEvent {
	var events []inotifyEvent

	for len(buf) >= inotifyEventHeader {
		wd := int32(binary.NativeEndian.Uint32(buf[0:4]))
		mask := binary.NativeEndian.Uint32(buf[4:8])
		cookie := binary.NativeEndian.Uint32(buf[8:12])
		nameLen := int(binary.NativeEndian.Uint32(buf[12:16]))

		if inotifyEventHeader+nameLen > len(buf) {
			break
		}

		name := string(buf[inotifyEventHeader : inotifyEventHeader+nameLen])
		if i := strings.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}

		events = append(events, inotifyEvent{wd: int(wd), mask: mask, cookie: cookie, name: name, isDir: mask&unix.IN_ISDIR != 0})
		buf = buf[inotifyEventHeader+nameLen:]
	}

	return events
}

// dispatch handles one read's events. last is when the previous read happened:
// everything after it may have been lost if the kernel queue overflowed.
func (im *inotifyMonitor) dispatch(ctx context.Context, last time.Time, events []inotifyEvent) {
	for _, ev := range events {
		switch {
		case ev.mask&unix.IN_Q_OVERFLOW != 0:
			log.Warn("File system event queue overflowed")
			im.parent.requestRecheck(ctx, last.Add(-recheckSlack))

		case ev.mask&unix.IN_IGNORED != 0:
			im.mu.Lock()
			delete(im.wds, ev.wd)
			im.mu.Unlock()

		case ev.mask&unix.IN_MOVE_SELF != 0:
			// A watched directory below a root is dropped by its parent's
			// IN_MOVED_FROM; only a moved root has no parent that reports it.
			im.mu.Lock()
			dir := im.wds[ev.wd]
			im.mu.Unlock()

			if _, root := im.roots[dir]; root {
				im.dropTree(dir)
			}

		default:
			im.handle(ctx, ev)
		}
	}
}

func (im *inotifyMonitor) handle(ctx context.Context, ev inotifyEvent) {
	if ev.name == "" {
		return
	}

	im.mu.Lock()
	dir, ok := im.wds[ev.wd]
	im.mu.Unlock()

	if !ok {
		return
	}

	path := filepath.Join(dir, ev.name)

	if im.parent.ignoredPath(path) || util.IsPathExcluded(path, im.parent.cfg.Monitor.ExcludeDirs) {
		return
	}

	if ev.isDir {
		switch {
		case ev.mask&unix.IN_MOVED_FROM != 0:
			im.dropTree(path)

		case ev.mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0:
			im.parent.enqueueDir(ctx, func() { im.parent.watchNewDir(ctx, path, im.addRecursive) })
		}

		return
	}

	switch {
	case ev.mask&unix.IN_CREATE != 0:
		im.parent.burst.noteCreated(path)
		im.touchIfPopulated(ctx, path)

	case ev.mask&unix.IN_MOVED_FROM != 0:
		im.rememberMove(ev.cookie, path)

	case ev.mask&unix.IN_MOVED_TO != 0:
		if old, ok := im.takeMove(ev.cookie); ok {
			im.parent.burst.observeRename(old, path)
		} else {
			im.parent.burst.noteCreated(path) // moved in from outside the watched tree
		}

		fallthrough

	case ev.mask&(unix.IN_CLOSE_WRITE|unix.IN_MODIFY) != 0:
		log.Debug("File system event", "file", path, "backend", "inotify")
		im.parent.event(ctx, path)
	}
}

// touchIfPopulated schedules a file that already has content when it appears.
// link(2) and O_TMPFILE with linkat create a file whole, with no write or
// close event after it. A new empty file waits for its writer.
func (im *inotifyMonitor) touchIfPopulated(ctx context.Context, path string) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}

	if st, ok := info.Sys().(*syscall.Stat_t); info.Size() > 0 || ok && st.Nlink > 1 {
		im.parent.event(ctx, path)
	}
}

type pendingMove struct {
	path string
	at   time.Time
}

// maxPendingMoves bounds the moves waiting for their other half.
const maxPendingMoves = 1024

// rememberMove keeps the old name of a rename until its new name arrives.
func (im *inotifyMonitor) rememberMove(cookie uint32, path string) {
	im.moveMu.Lock()
	defer im.moveMu.Unlock()

	if len(im.moves) >= maxPendingMoves {
		for c, m := range im.moves {
			if time.Since(m.at) > 2*time.Second {
				delete(im.moves, c)
			}
		}

		if len(im.moves) >= maxPendingMoves {
			return
		}
	}

	im.moves[cookie] = pendingMove{path, time.Now()}
}

// takeMove returns the old name for a rename's cookie. A file moved out of the
// watched tree never gets a second half; those entries age out in rememberMove.
func (im *inotifyMonitor) takeMove(cookie uint32) (string, bool) {
	im.moveMu.Lock()
	defer im.moveMu.Unlock()

	m, ok := im.moves[cookie]
	delete(im.moves, cookie)

	return m.path, ok
}

func (im *inotifyMonitor) Info() (string, int) { return "inotify", im.watchCount() }

// Start reads inotify events until ctx is cancelled.
func (im *inotifyMonitor) Start(ctx context.Context) error {
	im.parent.logRoots()
	log.Info("File system monitor started", "backend", "inotify", "watched_dirs", im.watchCount())

	stop := context.AfterFunc(ctx, im.close)
	defer stop()

	buf := make([]byte, 64*1024)

	for {
		n, err := im.file.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
				log.Info("File system monitor stopped", "backend", "inotify")
				return nil
			}

			return fmt.Errorf("failed to read inotify events: %w", err)
		}

		prev := time.Unix(0, im.lastEvent.Swap(time.Now().UnixNano()))
		im.dispatch(ctx, prev, parseInotify(buf[:n]))
	}
}

func (im *inotifyMonitor) close() {
	im.closeOnce.Do(func() {
		im.closed.Store(true)
		im.file.Close()
	})
}

// Stop closes the inotify descriptor and waits for in-flight work.
func (im *inotifyMonitor) Stop() error {
	im.close()
	im.parent.wg.Wait()

	return nil
}
