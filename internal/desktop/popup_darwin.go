package desktop

import (
	"context"
	"os/exec"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// NewPopup returns a function that shows an alert as a macOS notification. The
// text goes to osascript as arguments, never inside the script, so a file name
// cannot inject AppleScript.
func NewPopup() func(Alert) {
	return func(a Alert) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, "/usr/bin/osascript",
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
			"-e", "end run",
			"--", a.Title, a.Body)

		if out, err := cmd.CombinedOutput(); err != nil {
			log.Warn("macOS did not accept the alert", "error", err, "output", string(out))
		}
	}
}
