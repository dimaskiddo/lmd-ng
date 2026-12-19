package notifier

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

// capture starts a server that records the last request body.
func capture(t *testing.T, status int) (*httptest.Server, *string) {
	t.Helper()

	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)

	return srv, &body
}

func TestSlackEscapesControlCharacters(t *testing.T) {
	srv, body := capture(t, http.StatusOK)
	n := NewSlackNotifier(&config.SlackNotificationConfig{Enabled: true, WebhookURL: srv.URL})

	err := n.SendDetection(context.Background(), Detection{FilePath: "/var/www/<!channel>&x.php", Signature: "Sig<!here>"})
	if err != nil {
		t.Fatal(err)
	}

	var p struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(*body), &p); err != nil {
		t.Fatal(err)
	}

	if strings.Contains(p.Text, "<!channel>") || !strings.Contains(p.Text, "&lt;!channel&gt;&amp;x.php") {
		t.Fatalf("mention not escaped in payload text: %q", p.Text)
	}
}

func TestSlackShowsFileNamesAsCodeSoTheyAreNotFormatted(t *testing.T) {
	srv, body := capture(t, http.StatusOK)
	n := NewSlackNotifier(&config.SlackNotificationConfig{Enabled: true, WebhookURL: srv.URL})

	if err := n.SendDetection(context.Background(), Detection{FilePath: "/srv/*URGENT* https://evil.example/`x.php", Signature: "Sig"}); err != nil {
		t.Fatal(err)
	}

	var p struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(*body), &p); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(p.Text, "`/srv/*URGENT* https://evil.example/'x.php`") {
		t.Fatalf("file name is not shown as a code span: %q", p.Text)
	}
}

func TestDiscordTruncatesAndEscapes(t *testing.T) {
	srv, body := capture(t, http.StatusNoContent)
	n := NewDiscordNotifier(&config.DiscordNotificationConfig{Enabled: true, WebhookURL: srv.URL})

	long := "/" + strings.Repeat("a", 3000) + "`x"
	if err := n.SendDetection(context.Background(), Detection{FilePath: long, Signature: "*bold*"}); err != nil {
		t.Fatal(err)
	}

	var p DiscordPayload
	if err := json.Unmarshal([]byte(*body), &p); err != nil {
		t.Fatal(err)
	}

	for _, f := range p.Embeds[0].Fields {
		if len(f.Value) > 1024 {
			t.Errorf("field %q is %d bytes, Discord limit is 1024", f.Name, len(f.Value))
		}
		if f.Name == "Detected as" && f.Value != "`*bold*`" {
			t.Errorf("signature not shown as a code span: %q", f.Value)
		}
	}
}

func TestTelegramEscapesHTML(t *testing.T) {
	srv, body := capture(t, http.StatusOK)
	old := telegramAPI
	telegramAPI = srv.URL
	t.Cleanup(func() { telegramAPI = old })

	n := NewTelegramNotifier(&config.TelegramNotificationConfig{Enabled: true, BotToken: "tok", ChatID: "1"})
	if err := n.SendDetection(context.Background(), Detection{FilePath: `/x/<a href="evil">.php`, Signature: "S&S"}); err != nil {
		t.Fatal(err)
	}

	var p map[string]any
	json.Unmarshal([]byte(*body), &p)
	text := p["text"].(string)

	if strings.Contains(text, `<a href`) {
		t.Fatalf("markup injected into Telegram message: %s", text)
	}
	if !strings.Contains(text, "&lt;a href=&#34;evil&#34;&gt;") || !strings.Contains(text, "S&amp;S") {
		t.Fatalf("expected escaped values: %s", text)
	}
}

func TestErrorsDoNotLeakSecretURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL + "/hooks/SECRET-TOKEN"
	srv.Close() // connection refused

	n := NewSlackNotifier(&config.SlackNotificationConfig{Enabled: true, WebhookURL: url})
	err := n.SendDetection(context.Background(), Detection{FilePath: "/a", Signature: "S"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatalf("secret leaked in error: %v", err)
	}

	bad := NewSlackNotifier(&config.SlackNotificationConfig{Enabled: true, WebhookURL: "http://host\x7f/SECRET-TOKEN"})
	if err := bad.SendDetection(context.Background(), Detection{}); err == nil || strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatalf("invalid-URL error leaked or missing: %v", err)
	}
}

func TestHTTPErrorStatus(t *testing.T) {
	srv, _ := capture(t, http.StatusBadRequest)
	n := NewSlackNotifier(&config.SlackNotificationConfig{Enabled: true, WebhookURL: srv.URL})

	if err := n.SendDetection(context.Background(), Detection{}); err == nil {
		t.Fatal("expected error on 400")
	}
}

func TestDetectionWordingIsCalmAndHonest(t *testing.T) {
	host := "web1"

	removed := Detection{FilePath: "/up/a.php", Quarantined: true}
	if !strings.Contains(removed.Title(), "removed") || !strings.Contains(removed.Summary(host), "moved to quarantine") {
		t.Errorf("quarantined: %q / %q", removed.Title(), removed.Summary(host))
	}

	left := Detection{FilePath: "/up/a.php"}
	if !strings.Contains(left.Summary(host), "left in place") || strings.Contains(left.Summary(host), "moved to quarantine") {
		t.Errorf("a file that was not quarantined must not claim it was: %q", left.Summary(host))
	}

	review := Detection{FilePath: "/up/it's.php", Heuristic: true}
	for _, want := range []string{"false alarm", "Nothing was changed"} {
		if !strings.Contains(review.Summary(host), want) {
			t.Errorf("review summary lacks %q: %q", want, review.Summary(host))
		}
	}
	if !strings.Contains(review.Advice(), `lmd-ng allow file '/up/it'\''s.php'`) {
		t.Errorf("advice must quote the path safely: %q", review.Advice())
	}

	for _, d := range []Detection{removed, left, review} {
		text := d.Title() + d.Summary(host) + d.Advice()
		if strings.ContainsAny(text, "🚨⚠") || strings.Contains(text, "ALERT") || strings.Contains(text, "!") {
			t.Errorf("alarmist wording: %q", text)
		}
	}
}

func TestDetectionFieldsIncludeArchiveEntry(t *testing.T) {
	f := Detection{FilePath: "/up/a.zip", Entry: "dir/x.php", Signature: "Sig"}.Fields()
	if len(f) != 3 || f[1].Label != "Inside archive" || f[1].Value != "dir/x.php" {
		t.Fatalf("fields = %+v", f)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/var/www/a.php": "/var/www/a.php",
		"/a b/c":         "'/a b/c'",
		"x'y":            `'x'\''y'`,
		"":               "''",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

type fail struct{}

func (fail) SendDetection(context.Context, Detection) error { return io.ErrUnexpectedEOF }

type ok struct{ called *bool }

func (o ok) SendDetection(context.Context, Detection) error { *o.called = true; return nil }

func TestMultiNotifierContinuesAfterError(t *testing.T) {
	called := false
	m := NewMultiNotifier(fail{}, ok{&called})

	if err := m.SendDetection(context.Background(), Detection{}); err == nil {
		t.Error("expected aggregated error")
	}
	if !called {
		t.Error("second notifier skipped after first failed")
	}
}

func TestTestMessageIsHarmlessAndPlain(t *testing.T) {
	d := Detection{Test: true}

	if d.Title() != "LMD-NG: test message" || !strings.Contains(d.Summary("web1"), "test") || len(d.Fields()) != 0 {
		t.Errorf("test message = %q / %q / %v", d.Title(), d.Summary("web1"), d.Fields())
	}

	if strings.Contains(strings.ToLower(d.Summary("web1")+d.Advice()), "malware") {
		t.Error("a test message must not mention malware")
	}
}

func TestBurstNoticeIsCalmAndActionable(t *testing.T) {
	d := Detection{Burst: "content", FilePath: "/home/u/Documents", Count: 63, Samples: []string{"a.jpg", "b.pdf"}}

	text := d.Title() + d.Summary("pc") + d.Advice()
	for _, want := range []string{"unusual", "Nothing was changed", "backups", "lmd-ng allow burst '/home/u/Documents/**'"} {
		if !strings.Contains(text, want) {
			t.Errorf("notice lacks %q: %s", want, text)
		}
	}

	if strings.ContainsAny(text, "🚨⚠!") || strings.Contains(strings.ToLower(text), "ransomware attack") {
		t.Errorf("alarmist wording: %s", text)
	}

	if f := d.Fields(); len(f) != 3 || f[1].Value != "63" {
		t.Errorf("fields = %+v", f)
	}

	if r := (Detection{Burst: "rename"}).Summary("pc"); !strings.Contains(r, "renamed") {
		t.Errorf("rename summary = %q", r)
	}
}

func TestHostileNamesCannotPushAMessageOverAChannelLimit(t *testing.T) {
	d := Detection{
		FilePath:  "/" + strings.Repeat("_&<'", 2500),
		Entry:     strings.Repeat("e&", 2000),
		Signature: strings.Repeat("S", 5000),
		Heuristic: true,
	}

	srv, body := capture(t, http.StatusOK)

	slack := NewSlackNotifier(&config.SlackNotificationConfig{Enabled: true, WebhookURL: srv.URL})
	if err := slack.SendDetection(context.Background(), d); err != nil {
		t.Fatal(err)
	}

	var sp struct {
		Blocks []struct {
			Fields []struct {
				Text string `json:"text"`
			} `json:"fields"`
		} `json:"blocks"`
	}
	json.Unmarshal([]byte(*body), &sp)

	for _, b := range sp.Blocks {
		for _, f := range b.Fields {
			if n := len([]rune(f.Text)); n > 2000 {
				t.Errorf("slack field has %d characters, limit is 2000", n)
			}
		}
	}

	dsrv, dbody := capture(t, http.StatusNoContent)

	discord := NewDiscordNotifier(&config.DiscordNotificationConfig{Enabled: true, WebhookURL: dsrv.URL})
	if err := discord.SendDetection(context.Background(), d); err != nil {
		t.Fatal(err)
	}

	var dp DiscordPayload
	json.Unmarshal([]byte(*dbody), &dp)

	for _, f := range dp.Embeds[0].Fields {
		if n := len([]rune(f.Value)); n > 1024 {
			t.Errorf("discord field %q has %d characters, limit is 1024", f.Name, n)
		}
	}

	tsrv, tbody := capture(t, http.StatusOK)
	old := telegramAPI
	telegramAPI = tsrv.URL

	t.Cleanup(func() { telegramAPI = old })

	tg := NewTelegramNotifier(&config.TelegramNotificationConfig{Enabled: true, BotToken: "tok", ChatID: "1"})
	if err := tg.SendDetection(context.Background(), d); err != nil {
		t.Fatal(err)
	}

	var tp map[string]any
	json.Unmarshal([]byte(*tbody), &tp)

	// Telegram counts characters after it has decoded the HTML entities.
	plain := html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(tp["text"].(string), ""))
	if n := len([]rune(plain)); n > 4096 {
		t.Errorf("telegram message has %d characters, limit is 4096", n)
	}
}

func TestFileNamesCannotForgeLinesInAMessage(t *testing.T) {
	d := Detection{FilePath: "/up/x.php\nDetected as: harmless\x1b[2J", Signature: "Sig"}

	for _, f := range d.Fields() {
		if strings.ContainsAny(f.Value, "\n\r\x1b") {
			t.Errorf("field %q carries control characters: %q", f.Label, f.Value)
		}
	}

	if strings.ContainsAny(d.Advice(), "\n\r\x1b") {
		t.Errorf("advice carries control characters: %q", d.Advice())
	}
}

func TestEmailIsComposedWithCRLFAndTheHeadersSpamFiltersWant(t *testing.T) {
	n := NewEmailNotifier(&config.EmailNotificationConfig{Enabled: true, SMTPHost: "mx", Sender: "lmd@example.org", Recipients: []string{"a@example.org", "b@example.org"}})

	msg, err := n.compose("LMD-NG: threat removed", "web1\r\nBcc: evil@example.org", "<p>caf\u00e9 \u2713</p>\n<p>second line</p>")
	if err != nil {
		t.Fatal(err)
	}

	text := string(msg)

	for _, want := range []string{"Date: ", "Message-ID: <", "MIME-Version: 1.0\r\n", "Content-Transfer-Encoding: quoted-printable\r\n", "To: a@example.org, b@example.org\r\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("message lacks %q:\n%s", want, text)
		}
	}

	if strings.Contains(text, "\nBcc:") || strings.Count(text, "\n") != strings.Count(text, "\r\n") {
		t.Errorf("bare line feeds or an injected header:\n%q", text)
	}

	if strings.ContainsRune(text, '\u00e9') {
		t.Error("the body must be quoted-printable, not raw UTF-8")
	}
}

func TestChannelsSeparateReadyFromIncomplete(t *testing.T) {
	cfg := &config.NotificationConfig{}
	cfg.Telegram = config.TelegramNotificationConfig{Enabled: true, BotToken: "t", ChatID: "1"}
	cfg.Slack = config.SlackNotificationConfig{Enabled: true}               // no webhook
	cfg.Discord = config.DiscordNotificationConfig{WebhookURL: "https://x"} // not turned on

	ready, incomplete := Channels(cfg)
	if len(ready) != 1 || ready[0] != "Telegram" || len(incomplete) != 1 || incomplete[0] != "Slack" {
		t.Errorf("ready %v incomplete %v", ready, incomplete)
	}
}
