package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
		if f.Name == "Signature" && f.Value != `\*bold\*` {
			t.Errorf("signature not escaped: %q", f.Value)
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

func TestDetectionOutcome(t *testing.T) {
	if !strings.Contains(Detection{Quarantined: true}.outcome(), "quarantined") {
		t.Error("quarantined outcome missing")
	}
	if strings.Contains(Detection{}.outcome(), "successfully quarantined") {
		t.Error("unquarantined detection must not claim quarantine")
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("héllo wörld", 5); len(got) > 5 || strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("truncate split a rune: %q", got)
	}
	if got := truncate("short", 100); got != "short" {
		t.Errorf("truncate changed short string: %q", got)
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
