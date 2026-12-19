package monitor

import (
	"os"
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
		stamp   time.Time
		matcher *util.PathMatcher
	)

	file := allowlist.Path(cfg)

	return func() *util.PathMatcher {
		mu.Lock()
		defer mu.Unlock()

		if time.Since(checked) < time.Minute && !checked.IsZero() {
			return matcher
		}

		checked = time.Now()

		info, err := os.Stat(file)
		if err != nil {
			matcher, stamp = nil, time.Time{}
			return nil
		}

		if info.ModTime().Equal(stamp) {
			return matcher
		}

		data, err := allowlist.Load(file)
		if err != nil {
			log.Warn("Could not read the allowlist for the document-change check", "error", err)
			return matcher
		}

		updated, err := util.NewPathMatcher(data.BurstPaths)
		if err != nil {
			log.Warn("Ignoring invalid paths in the allowlist for the document-change check", "error", err)
			return matcher
		}

		matcher, stamp = updated, info.ModTime()

		return matcher
	}
}
