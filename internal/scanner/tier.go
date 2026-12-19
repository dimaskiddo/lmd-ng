package scanner

import (
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/notifier"
)

// Tier says how far a detection can be trusted.
type Tier uint8

const (
	// TierHash is an exact match on file or PE-section hash: reliable.
	TierHash Tier = iota
	// TierHeuristic is a pattern match (HEX, NDB, YARA): useful, but it can hit
	// innocent files, so it is reported without acting on the file.
	TierHeuristic
)

// TierOf classifies a signature type as reported in ScanResult.SignatureType.
func TierOf(sigType string) Tier {
	if sigType == "HEX" || sigType == "YARA" || sigType == "WEBSHELL" || strings.HasSuffix(sigType, "-NDB") {
		return TierHeuristic
	}

	return TierHash
}

// HeuristicOnly reports whether results is non-empty and every result is a pattern match.
func HeuristicOnly(results []*ScanResult) bool {
	for _, r := range results {
		if TierOf(r.SignatureType) == TierHash {
			return false
		}
	}

	return len(results) > 0
}

// primary returns the result that best describes a file: a hash match if
// there is one, else the first result.
func primary(results []*ScanResult) *ScanResult {
	for _, r := range results {
		if TierOf(r.SignatureType) == TierHash {
			return r
		}
	}

	return results[0]
}

// NewDetection builds the notification for a file's results.
func NewDetection(path string, results []*ScanResult, action Action) notifier.Detection {
	best := primary(results)
	entry, _, _ := ArchiveEntry(best.DetectionID)

	return notifier.Detection{
		FilePath:    path,
		Signature:   best.SignatureName,
		Quarantined: action == ActionQuarantined,
		Cleaned:     action == ActionCleaned,
		Heuristic:   HeuristicOnly(results),
		Entry:       entry,
	}
}
