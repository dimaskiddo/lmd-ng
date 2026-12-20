package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// configSettle is how long the config file must stay quiet before it is reloaded,
// so a save that touches it several times reloads once.
const configSettle = time.Second

// watchConfig signals once each time the config file has changed and settled.
// It watches the folder, because an atomic save replaces the file instead of
// writing into it. With no file, or when watching fails, it never signals and
// a change applies on SIGHUP or restart.
func watchConfig(ctx context.Context, file string) <-chan struct{} {
	changed := make(chan struct{}, 1)

	if file == "" {
		return changed
	}

	if abs, err := filepath.Abs(file); err == nil {
		file = abs
	}

	// A symlinked config is edited at its target, in the target's folder.
	if target, err := filepath.EvalSymlinks(file); err == nil {
		file = target
	}

	w, err := fsnotify.NewWatcher()
	if err != nil {
		log.Warn("Cannot watch the config file; a change needs SIGHUP or a restart", "error", err)
		return changed
	}

	if err := w.Add(filepath.Dir(file)); err != nil {
		w.Close()
		log.Warn("Cannot watch the config folder; a change needs SIGHUP or a restart", "error", err)

		return changed
	}

	go func() {
		defer w.Close()

		settle := time.NewTimer(configSettle)
		settle.Stop()

		for {
			select {
			case <-ctx.Done():
				return

			case ev, ok := <-w.Events:
				if !ok {
					return
				}

				if filepath.Clean(ev.Name) == file && ev.Has(fsnotify.Write|fsnotify.Create|fsnotify.Rename) {
					settle.Reset(configSettle)
				}

			case err, ok := <-w.Errors:
				if !ok {
					return
				}

				log.Warn("Config file watcher error", "error", err)

			case <-settle.C:
				select {
				case changed <- struct{}{}:
				default:
				}
			}
		}
	}()

	return changed
}
