package notifier

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// DiscordEmbed represents a Discord message embed.
type DiscordEmbed struct {
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color,omitempty"`
	Fields      []DiscordField `json:"fields,omitempty"`
	Footer      *DiscordFooter `json:"footer,omitempty"`
	Timestamp   string         `json:"timestamp,omitempty"`
}

// DiscordField represents a field within a Discord embed.
type DiscordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// DiscordFooter represents the footer of a Discord embed.
type DiscordFooter struct {
	Text string `json:"text"`
}

// DiscordPayload is the top-level JSON payload sent to a Discord webhook.
type DiscordPayload struct {
	Username string         `json:"username,omitempty"`
	Embeds   []DiscordEmbed `json:"embeds,omitempty"`
}

// DiscordNotifier handles sending notifications to a Discord channel via webhook.
type DiscordNotifier struct {
	cfg *config.DiscordNotificationConfig
}

// NewDiscordNotifier creates a new DiscordNotifier with the given configuration.
func NewDiscordNotifier(cfg *config.DiscordNotificationConfig) *DiscordNotifier {
	return &DiscordNotifier{
		cfg: cfg,
	}
}

func discordReady(c *config.DiscordNotificationConfig) bool {
	return c.Enabled && c.WebhookURL != ""
}

// discordMarkdown backslash-escapes characters Discord would render as formatting.
var discordMarkdown = strings.NewReplacer(
	`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", `\`+"`", "|", `\|`, ">", `\>`,
)

// codeSpan shows s verbatim. A backtick cannot be escaped inside a code span, so
// it is swapped for a quote; nothing else grows, which keeps the value inside
// Discord's 1024-character field limit.
func codeSpan(s string) string {
	return "`" + strings.ReplaceAll(s, "`", "'") + "`"
}

// color picks a calm accent: green when handled, amber for a review, red only
// for known malware left in place.
func (d Detection) color() int {
	switch d.tone() {
	case toneRemoved:
		return 3066993
	case toneReview:
		return 15844367
	default:
		return 15158332
	}
}

// SendDetection sends a rich embed message to a Discord channel. Field values
// stay under Discord's 1024-character limit, which otherwise rejects the alert.
func (n *DiscordNotifier) SendDetection(ctx context.Context, d Detection) error {
	if !discordReady(n.cfg) {
		return nil
	}

	host := hostname()

	fields := []DiscordField{{Name: "Time", Value: timestamp()}}
	for _, f := range d.Fields() {
		fields = append(fields, DiscordField{Name: f.Label, Value: codeSpan(f.Value)})
	}

	fields = append(fields, DiscordField{Name: "Next step", Value: codeSpan(d.Advice())})

	payload := DiscordPayload{
		Username: "LMD-NG",
		Embeds: []DiscordEmbed{
			{
				Title:       d.Title(),
				Description: discordMarkdown.Replace(d.Summary(host)),
				Color:       d.color(),
				Fields:      fields,
				Footer:      &DiscordFooter{Text: "Linux Malware Detect - Next Generation"},
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
			},
		},
	}

	if err := postJSON(ctx, "discord", n.cfg.WebhookURL, payload, http.StatusNoContent, http.StatusOK); err != nil {
		return err
	}

	log.Info("Detection notification sent to Discord successfully")
	return nil
}
