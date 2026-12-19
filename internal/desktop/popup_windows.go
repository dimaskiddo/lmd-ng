package desktop

import (
	"sync/atomic"

	"golang.org/x/sys/windows"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// NewPopup returns a function that shows an alert in a message box. One box is
// open at a time; alerts that arrive meanwhile are dropped, since the daemon
// already folds bursts into one summary.
// ponytail: a plain message box; a WinRT toast is the upgrade path.
func NewPopup() func(Alert) {
	var open atomic.Bool

	return func(a Alert) {
		if !open.CompareAndSwap(false, true) {
			log.Debug("An alert box is still open, alert dropped")
			return
		}

		title, err1 := windows.UTF16PtrFromString(a.Title)

		body, err2 := windows.UTF16PtrFromString(a.Body)
		if err1 != nil || err2 != nil {
			open.Store(false)
			return
		}

		go func() {
			defer open.Store(false)

			if _, err := windows.MessageBox(0, body, title, windows.MB_OK|windows.MB_ICONWARNING|windows.MB_TOPMOST|windows.MB_SETFOREGROUND); err != nil {
				log.Warn("Windows did not show the alert", "error", err)
			}
		}()
	}
}
