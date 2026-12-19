//go:build !darwin

package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// closedWatcher ends Start. Stop closes the watcher after the context is
// cancelled, so a closed channel then is a normal shutdown, not a failure that
// would make the daemon exit (or, on reload, not restart).
func closedWatcher(ctx context.Context, which string) error {
	if ctx.Err() != nil {
		return nil
	}

	return fmt.Errorf("fsnotify %s channel closed", which)
}

// otherMonitor implements monitorImpl using fsnotify (inotify on Linux,
// ReadDirectoryChangesW on Windows). It recursively walks directories and
// adds each one individually to the watcher.
type otherMonitor struct {
	parent  *Monitor
	watcher *fsnotify.Watcher
}

func newFsnotifyMonitor(m *Monitor) (monitorImpl, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("failed to create fsnotify watcher: %w", err)
	}

	om := &otherMonitor{
		parent:  m,
		watcher: watcher,
	}

	m.rewatch = om.addRecursive
	m.watchRoots(om.addRecursive)

	return om, nil
}

// addRecursive adds a path and all its subdirectories to the watcher.
func (om *otherMonitor) addRecursive(path string) error {
	return om.parent.walkDirs(path, func(dir string) error {
		if err := om.watcher.Add(dir); err != nil {
			log.Warn("Failed to add path to watcher, continuing", "path", dir, "error", err)
			return nil
		}

		log.Debug("Monitoring directory", "path", dir, "backend", "fsnotify")
		return nil
	})
}

// handleEvent processes a single fsnotify event. It stays cheap: files only
// get scheduled, directory work goes to the directory worker.
func (om *otherMonitor) handleEvent(ctx context.Context, name string, op fsnotify.Op) {
	if op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename) == 0 || om.parent.ignoredPath(name) {
		return
	}

	if op&fsnotify.Create != 0 {
		om.parent.burst.noteCreated(name)
	}

	// A plain write cannot turn a file into a directory, so skip the stat.
	if op&(fsnotify.Create|fsnotify.Rename) != 0 {
		if info, err := os.Lstat(name); err == nil && info.IsDir() {
			// A removed directory never reaches here: Lstat fails, and fsnotify
			// drops its own watch.
			if op&fsnotify.Create != 0 {
				om.parent.enqueueDir(ctx, func() { om.parent.watchNewDir(ctx, name, om.addRecursive) })
			}

			return
		}
	}

	if util.IsPathExcluded(name, om.parent.cfg.Monitor.ExcludeDirs) {
		return
	}

	log.Debug("File system event", "file", name, "event", op.String())
	om.parent.event(ctx, name)
}

func (om *otherMonitor) Info() (string, int) { return "fsnotify", len(om.watcher.WatchList()) }

// Start begins monitoring using fsnotify.
func (om *otherMonitor) Start(ctx context.Context) error {
	om.parent.logRoots()
	log.Info("File system monitor started", "backend", "fsnotify", "watched_dirs", len(om.watcher.WatchList()))

	for {
		select {
		case event, ok := <-om.watcher.Events:
			if !ok {
				return closedWatcher(ctx, "event")
			}
			om.handleEvent(ctx, event.Name, event.Op)

		case err, ok := <-om.watcher.Errors:
			if !ok {
				return closedWatcher(ctx, "error")
			}

			log.Error("FSNotify error", "error", err)

			if errors.Is(err, fsnotify.ErrEventOverflow) {
				om.parent.requestRecheck(ctx, time.Now().Add(-overflowLookback))
			}

		case <-ctx.Done():
			log.Info("File system monitor stopped", "backend", "fsnotify")
			return om.watcher.Close()
		}
	}
}

// Stop stops the fsnotify watcher and waits for in-flight event handlers to complete.
func (om *otherMonitor) Stop() error {
	err := om.watcher.Close()
	om.parent.wg.Wait()
	return err
}
