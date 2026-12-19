package notifier

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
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

func slackReady(c *config.SlackNotificationConfig) bool {
	return c.Enabled && c.WebhookURL != ""
}

// maxSlackText stays under Slack's 2000-character limit for a section field.
const maxSlackText = 1800

// slackText escapes s, shortens it and shows it as code, so a file name such as
// "*URGENT* https://evil.example" stays plain text instead of being formatted
// or linked. Escaping can multiply a character by five, so cutting first would
// still overshoot; a cut never leaves half an entity.
func slackText(s string) string {
	s = util.CutRunes(slackEscape.Replace(s), maxSlackText)

	if i := strings.LastIndexByte(s, '&'); i >= 0 && !strings.Contains(s[i:], ";") {
		s = s[:i]
	}

	return "`" + strings.ReplaceAll(s, "`", "'") + "`"
}

// slackEscape applies Slack's required control-character escaping. Without it
// a file named "<!channel>.php" would ping the whole channel.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// SendDetection sends a Block Kit formatted message to a Slack channel.
func (n *SlackNotifier) SendDetection(ctx context.Context, d Detection) error {
	if !slackReady(n.cfg) {
		return nil
	}

	host := slackEscape.Replace(Hostname())

	fields := []any{map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Time:*\n%s", timestamp())}}
	for _, f := range d.Fields() {
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*%s:*\n%s", f.Label, slackText(f.Value)),
		})
	}

	title := slackEscape.Replace(d.Title())

	payload := map[string]any{
		"text": fmt.Sprintf("%s: %s", title, slackText(label(d.FilePath))),
		"blocks": []any{
			map[string]any{
				"type": "header",
				"text": map[string]any{"type": "plain_text", "text": d.Title()},
			},
			map[string]any{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": slackEscape.Replace(d.Summary(host))},
			},
			map[string]any{"type": "divider"},
			map[string]any{"type": "section", "fields": fields},
			map[string]any{
				"type": "context",
				"elements": []any{
					map[string]any{"type": "plain_text", "text": d.Advice()},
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
