package notifier

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// telegramAPI is a variable so tests can point it at a local server.
var telegramAPI = "https://api.telegram.org"

// TelegramNotifier handles sending notifications to a Telegram chat.
type TelegramNotifier struct {
	cfg *config.TelegramNotificationConfig
}

// NewTelegramNotifier creates a new TelegramNotifier with the given configuration.
func NewTelegramNotifier(cfg *config.TelegramNotificationConfig) *TelegramNotifier {
	return &TelegramNotifier{
		cfg: cfg,
	}
}

func telegramReady(c *config.TelegramNotificationConfig) bool {
	return c.Enabled && c.BotToken != "" && c.ChatID != ""
}

// SendDetection sends an HTML formatted message to Telegram. File names are
// attacker-controlled, so every value is escaped: unescaped markup makes the
// API reject the message and drops the alert.
func (n *TelegramNotifier) SendDetection(ctx context.Context, d Detection) error {
	if !telegramReady(n.cfg) {
		return nil
	}

	host := Hostname()

	var msg strings.Builder
	fmt.Fprintf(&msg, "<b>%s</b>\n\n%s\n\n", html.EscapeString(d.Title()), html.EscapeString(d.Summary(host)))

	for _, f := range d.Fields() {
		fmt.Fprintf(&msg, "<b>%s:</b> <code>%s</code>\n", html.EscapeString(f.Label), html.EscapeString(f.Value))
	}

	fmt.Fprintf(&msg, "<b>Time:</b> %s\n\n%s", html.EscapeString(timestamp()), html.EscapeString(d.Advice()))
	message := msg.String()

	payload := map[string]any{
		"chat_id":    n.cfg.ChatID,
		"text":       message,
		"parse_mode": "HTML",
	}

	target := fmt.Sprintf("%s/bot%s/sendMessage", telegramAPI, n.cfg.BotToken)
	if err := postJSON(ctx, "telegram", target, payload, http.StatusOK); err != nil {
		return err
	}

	log.Info("Detection notification sent to Telegram successfully")
	return nil
}
