package scanner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/disinfect"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
)

// Action is what Respond did to a detected file.
type Action uint8

const (
	// ActionNone reports the file and leaves it as it was.
	ActionNone Action = iota
	// ActionQuarantined moved the file to quarantine.
	ActionQuarantined
	// ActionCleaned replaced the file with a cleaned copy; the original is in quarantine.
	ActionCleaned
)

// Respond acts on a detection: it cleans the file when a cleaner rule fits and
// quarantine.clean is on, else quarantines it when quarantine is enabled, then
// notifies when n is set. Notification happens whether or not the file was
// handled, and says which. Pattern-only matches (HEX, NDB) are reported but the
// file is left alone unless heuristic_action is "quarantine" or a rule cleans
// it; a hash match is a known sample, so it is never cleaned. rescan checks a
// cleaned copy and may be nil, which turns cleaning off.
func Respond(ctx context.Context, cfg *config.Config, qm quarantine.Manager, n notifier.Notifier, path string, results []*ScanResult, rescan FileScanFunc) Action {
	action := ActionNone
	best := primary(results)

	switch {
	case !cfg.Quarantine.Enabled || qm == nil:

	case tryClean(ctx, cfg, qm, path, results, rescan):
		action = ActionCleaned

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
			action = ActionQuarantined
		}
	}

	if n != nil {
		if err := n.SendDetection(ctx, NewDetection(path, results, action)); err != nil {
			log.Error("Failed to send detection notification", "file", path, "error", err)
		}
	}

	return action
}

// CleanCheckable reports whether a cleaned copy, staged in the quarantine
// folder, is scanned under the same path policy as the file it came from. A
// trusted zone or hash allowlist covering that folder would let a copy that
// still matches pass.
func CleanCheckable(cfg *config.Config) bool {
	return NewPipeline(cfg).PathNeutral(filepath.Join(cfg.Quarantine.Path, "q"))
}

// tryClean removes the injected code with the cleaner rules that fit the
// detections. It reports whether the file was cleaned; any other outcome
// leaves the file as it was, for the caller to handle as a plain detection.
func tryClean(ctx context.Context, cfg *config.Config, qm quarantine.Manager, path string, results []*ScanResult, rescan FileScanFunc) bool {
	if !cfg.Quarantine.Clean || rescan == nil || !HeuristicOnly(results) {
		return false
	}

	if !CleanCheckable(cfg) {
		log.Warn("Not cleaning: pattern checks are off in the quarantine folder, so a cleaned copy could not be verified")
		return false
	}

	names := make([]string, len(results))

	for i, r := range results {
		// A rule cleans text, not the inside of an archive.
		if _, _, inArchive := ArchiveEntry(r.DetectionID); inArchive {
			return false
		}

		names[i] = r.SignatureName
	}

	rules, err := disinfect.Load(cfg.CleanRulesDir())
	if err != nil {
		log.Warn("Cannot read the cleaner rules", "error", err)
		return false
	}

	script := rules.For(names)
	if script == nil {
		return false
	}

	// The copy must be clean to every engine, not only to the rule that was
	// applied: anything still matching sends the file back to quarantine.
	verify := func(ctx context.Context, copyPath string) error {
		again, err := rescan(ctx, copyPath)
		if err != nil {
			return err
		}

		if len(again) > 0 {
			return fmt.Errorf("still detected as %s", again[0].SignatureName)
		}

		return nil
	}

	best := primary(results)

	_, err = qm.Clean(ctx, path, best.SignatureName, best.SignatureType, script.Apply, verify)

	switch {
	case err == nil:
		return true

	case errors.Is(err, fs.ErrNotExist):
		log.Debug("File already handled by another process", "file", path)

	default:
		log.Info("The file could not be cleaned, handling it as a detection", "file", path, "reason", err)
	}

	return false
}
