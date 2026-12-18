package notifier

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// SlackNotifier handles sending notifications to a Slack channel via incoming webhook.
type SlackNotifier struct {
	cfg *config.SlackNotificationConfig
}

// NewSlackNotifier creates a new SlackNotifier with the given configuration.
func NewSlackNotifier(cfg *config.SlackNotificationConfig) *SlackNotifier {
	return &SlackNotifier{
		cfg: cfg,
	}
}

// slackEscape applies Slack's required control-character escaping. Without it
// a file named "<!channel>.php" would ping the whole channel.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// SendDetection sends a Block Kit formatted message to a Slack channel.
func (n *SlackNotifier) SendDetection(ctx context.Context, d Detection) error {
	if !n.cfg.Enabled || n.cfg.WebhookURL == "" {
		return nil
	}

	host := slackEscape.Replace(hostname())
	// Slack rejects section fields over 2000 characters.
	path := slackEscape.Replace(truncate(d.FilePath, 1500))
	signature := slackEscape.Replace(truncate(d.Signature, 500))

	field := func(label, value string) map[string]any {
		return map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*%s:*\n%s", label, value)}
	}

	payload := map[string]any{
		"text": fmt.Sprintf("LMD-NG Malware Alert — %s in %s", signature, path),
		"blocks": []any{
			map[string]any{
				"type": "header",
				"text": map[string]any{"type": "plain_text", "text": "🚨 LMD-NG Malware Alert"},
			},
			map[string]any{
				"type": "section",
				"text": map[string]any{
					"type": "mrkdwn",
					"text": fmt.Sprintf("Malware has been %s on *%s*.", d.outcome(), host),
				},
			},
			map[string]any{"type": "divider"},
			map[string]any{
				"type": "section",
				"fields": []any{
					field("Host", host),
					field("Time", timestamp()),
					field("File Path", path),
					field("Signature", signature),
				},
			},
			map[string]any{"type": "divider"},
			map[string]any{
				"type": "context",
				"elements": []any{
					map[string]any{"type": "plain_text", "text": "Linux Malware Detect - Next Generation"},
				},
			},
		},
	}

	if err := postJSON(ctx, "slack", n.cfg.WebhookURL, payload, http.StatusOK); err != nil {
		return err
	}

	log.Info("Detection notification sent to Slack successfully")
	return nil
}
