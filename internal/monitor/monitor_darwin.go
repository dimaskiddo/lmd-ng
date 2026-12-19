//go:build darwin

package monitor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsevents"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// darwinMonitor implements monitorImpl using macOS FSEvents.
// FSEvents natively supports recursive directory watching without requiring
// a file descriptor per watched directory, eliminating kqueue limits entirely.
type darwinMonitor struct {
	parent   *Monitor
	streams  []*fsevents.EventStream
	stopOnce sync.Once
}

func newPlatformMonitor(m *Monitor) (monitorImpl, error) {
	dm := &darwinMonitor{parent: m}

	for _, path := range m.cfg.Monitor.Paths {
		if evalPath, err := filepath.EvalSymlinks(path); err == nil {
			path = evalPath
		}

		info, err := os.Stat(path)
		if err != nil {
			log.Error("Failed to stat monitor path", "path", path, "error", err)
			continue
		}

		if !info.IsDir() {
			log.Warn("FSEvents only watches directories, skipping file", "path", path)
			continue
		}

		// Pre-create a buffered Events channel so the first FSEvents callback does
		// not block on a full unbuffered send before the reader goroutine starts.
		es := &fsevents.EventStream{
			Paths:   []string{path},
			Latency: 200 * time.Millisecond,
			Flags:   fsevents.FileEvents | fsevents.NoDefer,
			Events:  make(chan []fsevents.Event, 8192),
		}

		dm.streams = append(dm.streams, es)
	}

	if len(dm.streams) == 0 {
		return nil, fmt.Errorf("no valid paths to monitor")
	}

	return dm, nil
}

// handleEvent processes a single FSEvents event. Files are only scheduled;
// directory work goes to the directory worker.
func (dm *darwinMonitor) handleEvent(ctx context.Context, path string, flags fsevents.EventFlags) {
	// Dropped events leave files unscanned that no later event mentions.
	if flags&(fsevents.MustScanSubDirs|fsevents.KernelDropped|fsevents.UserDropped) != 0 {
		dm.parent.requestRecheck(ctx, time.Now().Add(-overflowLookback))
	}

	isCreate := flags&fsevents.ItemCreated != 0
	isModify := flags&fsevents.ItemModified != 0
	isRename := flags&fsevents.ItemRenamed != 0

	if !(isCreate || isModify || isRename) || dm.parent.ignoredPath(path) {
		return
	}

	if isCreate {
		dm.parent.burst.noteCreated(path)
	}

	if isCreate || isRename {
		if info, err := os.Lstat(path); err == nil && info.IsDir() {
			dm.parent.enqueueDir(ctx, func() { dm.parent.scanTree(ctx, path, time.Time{}) })
			return
		}
	}

	if util.IsPathExcluded(path, dm.parent.cfg.Monitor.ExcludeDirs) {
		return
	}

	log.Debug("File system event", "file", path, "flags", fmt.Sprintf("0x%x", flags))
	dm.parent.event(ctx, path)
}

// Start begins monitoring using FSEvents. It starts reader goroutines FIRST,
// then starts the streams to prevent dispatch queue deadlocks.
func (dm *darwinMonitor) Start(ctx context.Context) error {
	// Readers must exist before the streams start, or the GCD dispatch queue
	// blocks on the first callback.
	merged := make(chan fsevents.Event, 4096)

	// FSEvents never closes a stream's Events channel, so each reader must
	// also watch ctx or it would outlive the monitor.
	for _, es := range dm.streams {
		dm.parent.wg.Add(1)
		go func(events chan []fsevents.Event) {
			defer dm.parent.wg.Done()
			for {
				select {
				case batch, ok := <-events:
					if !ok {
						return
					}

					for _, ev := range batch {
						select {
						case merged <- ev:
						case <-ctx.Done():
							return
						}
					}

				case <-ctx.Done():
					return
				}
			}
		}(es.Events)
	}

	for _, es := range dm.streams {
		if err := es.Start(); err != nil {
			log.Error("Failed to start FSEvents stream", "paths", es.Paths, "error", err)
		}
	}

	dm.parent.logRoots()
	log.Info("File system monitor started", "backend", "fsevents", "streams", len(dm.streams))

	for {
		select {
		case ev := <-merged:
			dm.handleEvent(ctx, ev.Path, ev.Flags)

		case <-ctx.Done():
			log.Info("File system monitor stopped", "backend", "fsevents")
			dm.stopStreams()

			return nil
		}
	}
}

func (dm *darwinMonitor) Info() (string, int) { return "fsevents", len(dm.streams) }

// stopStreams stops every FSEvents stream once; Start and Stop can both reach it.
func (dm *darwinMonitor) stopStreams() {
	dm.stopOnce.Do(func() {
		for _, es := range dm.streams {
			es.Stop()
		}
	})
}

// Stop stops all FSEvent streams and waits for in-flight goroutines to complete.
func (dm *darwinMonitor) Stop() error {
	dm.stopStreams()

	dm.parent.wg.Wait()
	return nil
}
