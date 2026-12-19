package status

import (
	"fmt"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/service"
)

func componentName(c service.Component) string {
	if c == service.ComponentRTP {
		return "real-time protection"
	}

	return "database server"
}

func orOff(s string) string {
	if s == "" {
		return "off"
	}

	return s
}

func capitalize(s string) string {
	if s == "" {
		return s
	}

	return strings.ToUpper(s[:1]) + s[1:]
}

// plural formats a count with its noun: "1 file", "3 files". Irregular forms
// are given as singular and plural.
func plural(n int, forms ...string) string {
	one, many := forms[0], forms[0]+"s"
	if len(forms) > 1 {
		many = forms[1]
	}

	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}

	return fmt.Sprintf("%s %s", formatInt(n), many)
}

// formatInt writes n with thousands separators.
func formatInt(n int) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return "-" + formatInt(-n)
	}

	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}

	return s
}

// humanDuration writes d at the one unit that reads best: "5 minutes", "3 days".
func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"

	case d < time.Hour:
		return plural(int(d/time.Minute), "minute")

	case d < 48*time.Hour:
		return plural(int(d/time.Hour), "hour")

	default:
		return plural(int(d/(24*time.Hour)), "day")
	}
}
