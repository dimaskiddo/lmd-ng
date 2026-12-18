package notifier

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// Detection describes one malware detection to report.
type Detection struct {
	FilePath    string
	Signature   string
	Quarantined bool
}

// outcome describes what happened to the file, for use in message bodies.
func (d Detection) outcome() string {
	if d.Quarantined {
		return "detected and successfully quarantined"
	}

	return "detected (not quarantined)"
}

// Notifier defines the interface for sending malware detection notifications.
type Notifier interface {
	SendDetection(ctx context.Context, d Detection) error
}

// MultiNotifier holds multiple Notifier implementations and broadcasts to all of them.
type MultiNotifier struct {
	notifiers []Notifier
}

// NewMultiNotifier creates a new MultiNotifier.
func NewMultiNotifier(notifiers ...Notifier) *MultiNotifier {
	return &MultiNotifier{
		notifiers: notifiers,
	}
}

// FromConfig builds a MultiNotifier from every enabled notification channel.
func FromConfig(cfg *config.NotificationConfig) *MultiNotifier {
	var notifiers []Notifier

	if cfg.Email.Enabled {
		notifiers = append(notifiers, NewEmailNotifier(&cfg.Email))
	}

	if cfg.Telegram.Enabled {
		notifiers = append(notifiers, NewTelegramNotifier(&cfg.Telegram))
	}

	if cfg.Discord.Enabled {
		notifiers = append(notifiers, NewDiscordNotifier(&cfg.Discord))
	}

	if cfg.Slack.Enabled {
		notifiers = append(notifiers, NewSlackNotifier(&cfg.Slack))
	}

	return NewMultiNotifier(notifiers...)
}

// SendDetection broadcasts the detection to all configured notifiers and
// aggregates any errors into a single error.
func (m *MultiNotifier) SendDetection(ctx context.Context, d Detection) error {
	var errs []error

	for _, n := range m.notifiers {
		if err := n.SendDetection(ctx, d); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		log.Debug("Failed to get hostname, using fallback", "error", err)
		return "Unknown"
	}

	return name
}

func timestamp() string {
	return time.Now().Format(time.RFC1123)
}

// truncate shortens s to at most max bytes on a rune boundary, marking the cut.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}

	cut := max - len("...")
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}

	return s[:cut] + "..."
}
