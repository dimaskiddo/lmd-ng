package scanner

import (
	"context"
	"errors"
	"io/fs"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
)

// Respond acts on a detection: it quarantines the file when quarantine is
// enabled, then notifies when n is set. Notification happens whether or not
// quarantine succeeded, and says which. Pattern-only matches (HEX, NDB) are
// reported but the file is left alone unless heuristic_action is "quarantine".
// It reports whether the file was quarantined.
func Respond(ctx context.Context, cfg *config.Config, qm quarantine.Manager, n notifier.Notifier, path string, results []*ScanResult) bool {
	quarantined := false
	best := primary(results)

	switch {
	case !cfg.Quarantine.Enabled || qm == nil:

	case HeuristicOnly(results) && cfg.Scanner.HeuristicAction != "quarantine":
		log.Info("Pattern-based match, leaving the file in place for review", "file", path, "signature", best.SignatureName)

	default:
		log.Info("Threat detected, quarantining file", "file", path, "detections", len(results))

		info := best.SignatureName
		if entry, _, ok := ArchiveEntry(best.DetectionID); ok {
			info += " (in archive: " + entry + ")"
		}

		if _, err := qm.Quarantine(ctx, path, info, best.SignatureType); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				log.Debug("File already handled by another process", "file", path)
			} else {
				log.Error("Failed to quarantine file", "file", path, "error", err)
			}
		} else {
			quarantined = true
		}
	}

	if n != nil {
		if err := n.SendDetection(ctx, NewDetection(path, results, quarantined)); err != nil {
			log.Error("Failed to send detection notification", "file", path, "error", err)
		}
	}

	return quarantined
}
