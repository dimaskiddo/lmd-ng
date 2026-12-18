package notifier

import (
	"context"
	"fmt"
	"html"
	"net/http"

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

// SendDetection sends an HTML formatted message to Telegram. File names are
// attacker-controlled, so every value is escaped: unescaped markup makes the
// API reject the message and drops the alert.
func (n *TelegramNotifier) SendDetection(ctx context.Context, d Detection) error {
	if !n.cfg.Enabled || n.cfg.BotToken == "" || n.cfg.ChatID == "" {
		return nil
	}

	message := fmt.Sprintf(
		"🚨 <b>LMD-NG Malware Alert</b>\n\n"+
			"Malware has been %s.\n\n"+
			"<b>Host:</b> %s\n"+
			"<b>Time:</b> %s\n"+
			"<b>File Path:</b> <code>%s</code>\n"+
			"<b>Signature:</b> %s",
		d.outcome(),
		html.EscapeString(hostname()),
		html.EscapeString(timestamp()),
		html.EscapeString(truncate(d.FilePath, 1500)),
		html.EscapeString(truncate(d.Signature, 500)),
	)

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
