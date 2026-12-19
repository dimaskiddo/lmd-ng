// Package desktop shows LMD-NG alerts as desktop popups. A root daemon cannot
// reach a user's session (the session bus, the macOS login session and Windows
// session 0 all belong to the user), so the daemon offers alerts on a local
// socket and a small per-user agent shows them.
package desktop

import (
	"os"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	maxTitle = 120
	maxBody  = 1000
	// maxLine bounds one alert on the wire; the agent drops anything longer.
	maxLine = 16 << 10
)

// Alert is one popup. It is sent as a single JSON line.
type Alert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	// Urgent marks a known threat left in place; everything else is routine.
	Urgent bool `json:"urgent"`
}

// FromDetection renders a detection with the same wording the other channels use.
func FromDetection(d notifier.Detection) Alert {
	host, err := os.Hostname()
	if err != nil {
		host = "this computer"
	}

	var b strings.Builder

	b.WriteString(d.Summary(host))

	for _, f := range d.Fields() {
		b.WriteString("\n" + f.Label + ": " + f.Value)
	}

	if advice := d.Advice(); advice != "" {
		b.WriteString("\n" + advice)
	}

	return Alert{
		Title:  d.Title(),
		Body:   util.CutRunes(b.String(), maxBody),
		Urgent: d.Burst == "" && !d.Test && d.Count <= 1 && !d.Quarantined && !d.Heuristic,
	}
}
