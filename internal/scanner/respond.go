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
// quarantine succeeded, and says which. It reports whether the file was
// quarantined.
func Respond(ctx context.Context, cfg *config.Config, qm quarantine.Manager, n notifier.Notifier, path string, results []*ScanResult) bool {
	quarantined := false

	if cfg.Quarantine.Enabled && qm != nil {
		log.Info("Threat detected, quarantining file", "file", path, "detections", len(results))

		if _, err := qm.Quarantine(ctx, path, results[0].SignatureName, results[0].SignatureType); err != nil {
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
		d := notifier.Detection{FilePath: path, Signature: results[0].SignatureName, Quarantined: quarantined}
		if err := n.SendDetection(ctx, d); err != nil {
			log.Error("Failed to send detection notification", "file", path, "error", err)
		}
	}

	return quarantined
}
