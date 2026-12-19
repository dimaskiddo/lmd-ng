package monitor

import (
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// allowedBurstPaths returns the paths the user excluded with `allow burst`,
// re-read when the allowlist file changes (checked at most once a minute).
func allowedBurstPaths(cfg *config.Config) func() *util.PathMatcher {
	var (
		mu      sync.Mutex
		checked time.Time
		built   bool
		version uint64
		matcher *util.PathMatcher
	)

	w := allowlist.NewWatcher(allowlist.Path(cfg))

	return func() *util.PathMatcher {
		mu.Lock()
		defer mu.Unlock()

		if !checked.IsZero() && time.Since(checked) < time.Minute {
			return matcher
		}

		checked = time.Now()

		data, v := w.Current()
		if built && v == version {
			return matcher
		}

		// Remembered even when the paths are invalid, so they are reported once.
		built, version = true, v

		updated, err := util.NewPathMatcher(data.BurstPaths)
		if err != nil {
			log.Warn("Ignoring invalid paths in the allowlist for the document-change check", "error", err)
			return matcher
		}

		matcher = updated

		return matcher
	}
}
