//go:build !linux && !darwin && !windows

package desktop

import "github.com/dimaskiddo/lmd-ng/internal/log"

// NewPopup has nothing to show alerts with on this system.
func NewPopup() func(Alert) {
	return func(Alert) { log.Warn("Desktop popups are not supported on this system") }
}
