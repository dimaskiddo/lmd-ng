package notifier

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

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

// Channels names the alert channels that are set up well enough to send, and
// the ones that are turned on but lack something.
func Channels(cfg *config.NotificationConfig) (ready, incomplete []string) {
	for _, c := range []struct {
		name            string
		enabled, usable bool
	}{
		{"Email", cfg.Email.Enabled, emailReady(&cfg.Email)},
		{"Telegram", cfg.Telegram.Enabled, telegramReady(&cfg.Telegram)},
		{"Discord", cfg.Discord.Enabled, discordReady(&cfg.Discord)},
		{"Slack", cfg.Slack.Enabled, slackReady(&cfg.Slack)},
		{"Desktop", cfg.Desktop.Enabled, cfg.Desktop.SocketPath != ""},
	} {
		switch {
		case c.enabled && c.usable:
			ready = append(ready, c.name)
		case c.enabled:
			incomplete = append(incomplete, c.name)
		}
	}

	return ready, incomplete
}

// FromConfig builds a notifier for every channel that is set up, with repeats
// and bursts kept in check. extra are channels the caller runs itself, such as
// the desktop feed; they sit behind the same limits.
func FromConfig(cfg *config.NotificationConfig, extra ...Notifier) Notifier {
	notifiers := slices.Clone(extra)

	if emailReady(&cfg.Email) {
		notifiers = append(notifiers, NewEmailNotifier(&cfg.Email))
	}

	if telegramReady(&cfg.Telegram) {
		notifiers = append(notifiers, NewTelegramNotifier(&cfg.Telegram))
	}

	if discordReady(&cfg.Discord) {
		notifiers = append(notifiers, NewDiscordNotifier(&cfg.Discord))
	}

	if slackReady(&cfg.Slack) {
		notifiers = append(notifiers, NewSlackNotifier(&cfg.Slack))
	}

	if _, incomplete := Channels(cfg); len(incomplete) > 0 {
		log.Warn("Some alert channels are turned on but not fully set up, so they send nothing", "channels", incomplete)
	}

	return NewLimiter(NewMultiNotifier(notifiers...))
}

// Flush sends what a rate-limiting notifier still holds back. A process that is
// about to exit calls it so the last summary is not lost.
func Flush(ctx context.Context, n Notifier) {
	if f, ok := n.(interface{ Flush(context.Context) }); ok {
		f.Flush(ctx)
	}
}

// SendDetection broadcasts the detection to all configured notifiers and
// aggregates any errors into a single error.
func (m *MultiNotifier) SendDetection(ctx context.Context, d Detection) error {
	// In parallel: a channel that is down takes up to a minute to give up, and
	// the scan worker that sent the alert waits for all of them.
	errs := make([]error, len(m.notifiers))

	var wg sync.WaitGroup

	for i, n := range m.notifiers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			errs[i] = n.SendDetection(ctx, d)
		}()
	}

	wg.Wait()

	return errors.Join(errs...)
}

// Hostname is this machine's name for messages, or a plain phrase when it cannot be read.
func Hostname() string {
	name, err := os.Hostname()
	if err != nil {
		log.Debug("Failed to get hostname, using fallback", "error", err)
		return "this computer"
	}

	return name
}

func timestamp() string {
	return time.Now().Format(time.RFC1123)
}
