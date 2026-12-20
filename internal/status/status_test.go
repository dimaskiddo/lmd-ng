package status

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/service"
)

type fakeDBS struct {
	pingErr, statusErr error
	data               *protocol.StatusData
}

func (f fakeDBS) Ping(context.Context) error { return f.pingErr }
func (f fakeDBS) Status(context.Context) (*protocol.StatusData, error) {
	return f.data, f.statusErr
}

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// healthy returns an Env in which everything is fine; tests break one thing.
func healthy() Env {
	cfg := &config.Config{}
	cfg.Monitor.Paths = []string{"/home"}
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.EnableEncryption = true
	cfg.Quarantine.EncryptionKey = "my-own-secret"
	cfg.Scanner.Archive.Enabled = true
	cfg.Scanner.HeuristicAction = "alert"
	cfg.Scheduler.UpdateInterval = "@daily"
	cfg.Scheduler.ScanInterval = "@every 4h"
	cfg.Updater.ClamAVDatabases = []string{"daily.cvd", "main.cvd"}

	return Env{
		Cfg: cfg,
		DBS: fakeDBS{data: &protocol.StatusData{SignatureCounts: map[string]int{"Total": 1234567}, UptimeSeconds: 3 * 86400}},
		RTPState: func() (*rtp.State, error) {
			return &rtp.State{Started: now.Add(-2 * time.Hour), Updated: now.Add(-5 * time.Second), Backend: "inotify", WatchedDirs: 12, Scans: 4200}, nil
		},
		Service:      func(service.Component) ServiceState { return ServiceRunning },
		Quarantined:  func(context.Context) (int, error) { return 3, nil },
		LastUpdate:   func() time.Time { return now.Add(-time.Hour) },
		CVDVersion:   func(string) (int, error) { return 27000, nil },
		InotifyLimit: func() (int, bool) { return 524288, true },
		Now:          func() time.Time { return now },
	}
}

func find(r Report, label string) *Item {
	for i := range r.Items {
		if r.Items[i].Label == label {
			return &r.Items[i]
		}
	}

	return nil
}

func TestHealthySystemIsProtectedWithNothingToDo(t *testing.T) {
	r := Collect(context.Background(), healthy())

	if r.Verdict != Protected || r.ExitCode() != 0 || !strings.Contains(r.Headline, "Everything is working") {
		t.Fatalf("verdict %s exit %d headline %q", r.Verdict, r.ExitCode(), r.Headline)
	}

	if it := find(r, "Known threats"); it == nil || it.Value != "1,234,567 signatures loaded" {
		t.Errorf("known threats item = %+v", it)
	}

	if it := find(r, "Database server"); it == nil || it.Value != "running, up 3 days" {
		t.Errorf("database server item = %+v", it)
	}
}

func TestDatabaseServerProblemsAreExplainedInPlainWords(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		whyHas   string
		fixHas   string
		verdict  Verdict
		exitCode int
	}{
		"not running": {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "is not running", "service start dbs", NotProtected, 2},
		"no socket":   {fmt.Errorf("dial unix /x.sock: %w", fs.ErrNotExist), "is not running", "service start dbs", NotProtected, 2},
		"permission":  {fmt.Errorf("open certs: %w", fs.ErrPermission), "not allowed", "sudo lmd-ng status", NotProtected, 2},
		"certificate": {x509.UnknownAuthorityError{}, "certificates", "service restart", NotProtected, 2},
		"timeout":     {context.DeadlineExceeded, "did not answer", "try again", NotProtected, 2},
		"version":     {errors.New("DBS error: unknown message type: 12"), "different version", "restart", NotProtected, 2},
	} {
		env := healthy()
		env.DBS = fakeDBS{pingErr: tc.err}

		r := Collect(context.Background(), env)
		it := find(r, "Database server")

		if it == nil || it.Severity != Fail {
			t.Errorf("%s: item = %+v", name, it)
			continue
		}

		if !strings.Contains(strings.ToLower(it.Why), tc.whyHas) || !strings.Contains(it.Fix, tc.fixHas) {
			t.Errorf("%s: why %q fix %q, want %q / %q", name, it.Why, it.Fix, tc.whyHas, tc.fixHas)
		}

		if strings.Contains(it.Why, "dial") || strings.Contains(it.Why, "syscall") || strings.Contains(it.Value, "&net") {
			t.Errorf("%s: raw error leaked into the plain-language text: %q", name, it.Why)
		}

		if it.Detail == "" {
			t.Errorf("%s: the technical detail must be kept for --verbose", name)
		}

		if r.Verdict != tc.verdict || r.ExitCode() != tc.exitCode {
			t.Errorf("%s: verdict %s exit %d", name, r.Verdict, r.ExitCode())
		}
	}
}

func TestClientThatCannotBeCreatedIsReportedNotCrashed(t *testing.T) {
	env := healthy()
	env.DBS, env.DBSErr = nil, fmt.Errorf("read client cert: %w", fs.ErrPermission)

	r := Collect(context.Background(), env)
	if it := find(r, "Database server"); it == nil || it.Severity != Fail || !strings.Contains(it.Fix, "sudo") {
		t.Errorf("item = %+v", it)
	}
}

func TestRealtimeProtectionDownMeansPartlyProtected(t *testing.T) {
	env := healthy()
	env.RTPState = func() (*rtp.State, error) { return nil, fs.ErrNotExist }

	r := Collect(context.Background(), env)
	it := find(r, "Real-time protection")

	if r.Verdict != PartlyProtected || it == nil || it.Severity != Fail || !strings.Contains(it.Why, "not being checked") {
		t.Fatalf("verdict %s item %+v", r.Verdict, it)
	}

	env.RTPState = func() (*rtp.State, error) { return &rtp.State{Updated: now.Add(-10 * time.Minute)}, nil }
	if r = Collect(context.Background(), env); r.Verdict != PartlyProtected {
		t.Error("a stale state file (killed RTP) must not count as running")
	}
}

func TestPausedRealtimeProtectionCountsAsDown(t *testing.T) {
	env := healthy()
	env.RTPState = func() (*rtp.State, error) {
		return &rtp.State{Updated: now.Add(-5 * time.Second), Started: now, Paused: true, PausedUntil: now.Add(30 * time.Minute)}, nil
	}

	r := Collect(context.Background(), env)
	it := find(r, "Real-time protection")

	if it == nil || it.Severity != Fail || !strings.HasPrefix(it.Value, "paused until ") || !strings.Contains(it.Fix, "rtp resume") {
		t.Fatalf("item = %+v", it)
	}

	if r.Verdict != PartlyProtected || r.ExitCode() != 2 {
		t.Errorf("verdict %s exit %d, want partly protected with exit 2", r.Verdict, r.ExitCode())
	}

	env.RTPState = func() (*rtp.State, error) {
		return &rtp.State{Updated: now.Add(-5 * time.Second), Started: now, Paused: true}, nil
	}

	if it := find(Collect(context.Background(), env), "Real-time protection"); it == nil || it.Value != "paused until you resume it" {
		t.Errorf("item = %+v", it)
	}
}

func TestWarningsKeepTheVerdictButChangeTheExitCode(t *testing.T) {
	for name, mutate := range map[string]func(*Env){
		"signatures too old": func(e *Env) { e.LastUpdate = func() time.Time { return now.Add(-9 * 24 * time.Hour) } },
		"never updated":      func(e *Env) { e.LastUpdate = func() time.Time { return time.Time{} } },
		"default key":        func(e *Env) { e.Cfg.Quarantine.EncryptionKey = config.DefaultEncryptionKey },
		"cleaning without rules": func(e *Env) {
			e.Cfg.Quarantine.Clean = true
			e.Cfg.App.SignaturesDir = t.TempDir()
		},
		"cleaning where the copy is checked less": func(e *Env) {
			e.Cfg.Quarantine.Clean = true
			e.Cfg.Quarantine.Path = t.TempDir()
			e.Cfg.Scanner.HashAllowlistPaths = []string{e.Cfg.Quarantine.Path}
		},
		"cleaning with an unusable rule": func(e *Env) {
			e.Cfg.Quarantine.Clean = true
			e.Cfg.App.SignaturesDir = t.TempDir()

			if err := os.MkdirAll(e.Cfg.CleanRulesDir(), 0o755); err != nil {
				t.Fatal(err)
			}

			for name, body := range map[string]string{"perl.rule": "perl -pi -e 's/x//' \"$1\"\n", "good.rule": "sed -i 's/x//' \"$1\"\n"} {
				if err := os.WriteFile(e.Cfg.CleanRulesDir()+"/"+name, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		},
		"cleaning without quarantine": func(e *Env) {
			e.Cfg.Quarantine.Clean = true
			e.Cfg.Quarantine.Enabled = false
		},
		"clamav missing": func(e *Env) {
			e.Cfg.Scanner.ClamAVEnabled = true
			e.CVDVersion = func(string) (int, error) { return 0, fs.ErrNotExist }
		},
		"service stopped": func(e *Env) { e.Service = func(service.Component) ServiceState { return ServiceStopped } },
		"not at boot":     func(e *Env) { e.Service = func(service.Component) ServiceState { return ServiceNotInstalled } },
		"dropped events": func(e *Env) {
			e.RTPState = func() (*rtp.State, error) {
				return &rtp.State{Updated: now, Started: now, Backend: "inotify", Dropped: 12}, nil
			}
		},
		"watch limit": func(e *Env) {
			e.InotifyLimit = func() (int, bool) { return 100, true }
			e.RTPState = func() (*rtp.State, error) {
				return &rtp.State{Updated: now, Started: now, Backend: "inotify", WatchedDirs: 90}, nil
			}
		},
	} {
		env := healthy()
		mutate(&env)

		r := Collect(context.Background(), env)
		if r.Verdict != Protected || r.ExitCode() != 1 {
			t.Errorf("%s: verdict %s exit %d, want protected with exit 1", name, r.Verdict, r.ExitCode())
		}

		var warned bool

		for _, it := range r.Items {
			if it.Severity == Warn {
				warned = true

				if it.Fix == "" {
					t.Errorf("%s: warning %q gives no way to fix it", name, it.Label)
				}
			}
		}

		if !warned {
			t.Errorf("%s: no warning raised", name)
		}
	}
}

func TestTextReportHasNoAnsiWithoutColorAndListsFixes(t *testing.T) {
	env := healthy()
	env.DBS = fakeDBS{pingErr: &net.OpError{Err: syscall.ECONNREFUSED}}
	r := Collect(context.Background(), env)

	var plain, colored, verbose bytes.Buffer
	WriteText(&plain, r, "v1.0", Style{})
	WriteText(&colored, r, "v1.0", Style{Color: true})
	WriteText(&verbose, r, "v1.0", Style{Verbose: true})

	if strings.Contains(plain.String(), "\x1b[") {
		t.Error("colour codes in plain output")
	}
	if !strings.Contains(colored.String(), "\x1b[31m") {
		t.Error("failures must be red when colour is on")
	}

	for _, want := range []string{"Not protected", "Needs attention", "What to do:", "service start dbs", "Database server"} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, plain.String())
		}
	}

	if strings.Contains(plain.String(), "Technical detail") || !strings.Contains(verbose.String(), "Technical detail: ") {
		t.Error("technical detail belongs to --verbose only")
	}
}

func TestJSONReportIsStable(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, Collect(context.Background(), healthy())); err != nil {
		t.Fatal(err)
	}

	var back struct {
		Verdict string `json:"verdict"`
		Items   []struct {
			Section, Label, Value, Severity string
		} `json:"items"`
	}

	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back.Verdict != "protected" || len(back.Items) == 0 || back.Items[0].Severity == "" {
		t.Fatalf("json = %s err %v", buf.String(), err)
	}
}

func TestColorWantedHonoursNoColor(t *testing.T) {
	null, _ := os.Open(os.DevNull)
	defer null.Close()

	file, _ := os.Create(t.TempDir() + "/out.txt")
	defer file.Close()

	if ColorWanted(null, false) || ColorWanted(file, false) {
		t.Error("a file or /dev/null is not a terminal and must not get colour")
	}

	t.Setenv("NO_COLOR", "1")

	if ColorWanted(os.Stdout, false) {
		t.Error("NO_COLOR must switch colour off")
	}
}

func TestHumanFormatting(t *testing.T) {
	for in, want := range map[string]string{
		formatInt(0):       "0",
		formatInt(999):     "999",
		formatInt(1000):    "1,000",
		formatInt(1234567): "1,234,567",
		plural(1, "file"):  "1 file",
		plural(0, "file"):  "0 files",
		plural(2, "archive was", "archives were"): "2 archives were",
		humanDuration(30 * time.Second):           "under a minute",
		humanDuration(5 * time.Minute):            "5 minutes",
		humanDuration(3 * time.Hour):              "3 hours",
		humanDuration(72 * time.Hour):             "3 days",
	} {
		if in != want {
			t.Errorf("got %q, want %q", in, want)
		}
	}
}

func TestAnIncompleteAlertChannelIsFlaggedNotListed(t *testing.T) {
	env := healthy()
	env.Cfg.Notification.Telegram = config.TelegramNotificationConfig{Enabled: true} // token and chat id missing
	env.Cfg.Notification.Slack = config.SlackNotificationConfig{Enabled: true, WebhookURL: "https://hooks.example/x"}

	r := Collect(context.Background(), env)

	if it := find(r, "Alerts"); it == nil || it.Severity != Warn || !strings.Contains(it.Value, "Telegram") || it.Fix == "" {
		t.Errorf("incomplete channel item = %+v", it)
	}

	if it := find(r, "Alerts sent to"); it == nil || it.Value != "Slack" {
		t.Errorf("only the working channel may be listed: %+v", it)
	}
}

func TestFolderProblemsAreExplainedForTheCommandThatRan(t *testing.T) {
	why, fix := explainFolder(fmt.Errorf("open: %w", fs.ErrPermission), "/var/q", "doctor")
	if !strings.Contains(why, "/var/q") || fix != "Run it as administrator: sudo lmd-ng doctor" {
		t.Errorf("permission: %q / %q", why, fix)
	}

	if why, _ := explainFolder(fs.ErrNotExist, "/var/q", "doctor"); strings.Contains(why, "not running") {
		t.Errorf("a missing folder is not a stopped server: %q", why)
	}

	if why, _ := explain(fmt.Errorf("x: %w", fs.ErrPermission), "the database server", "doctor"); !strings.Contains(why, "database server") {
		t.Errorf("server permission: %q", why)
	}
}

func TestClamAVStatusReadsTheNewerOfCvdAndCld(t *testing.T) {
	env := healthy()
	env.Cfg.Scanner.ClamAVEnabled = true
	env.Cfg.App.ClamAVDir = "/db"
	env.Cfg.Updater.ClamAVDatabases = []string{"daily.cvd", "main.cvd"}
	env.CVDVersion = func(path string) (int, error) {
		switch path {
		case "/db/daily.cld":
			return 28000, nil
		case "/db/daily.cvd":
			return 27000, nil
		case "/db/main.cvd":
			return 62, nil
		}

		return 0, fs.ErrNotExist
	}

	it := find(Collect(context.Background(), env), "ClamAV signatures")
	if it == nil || it.Severity != Good || !strings.Contains(it.Value, "daily 28000") || !strings.Contains(it.Value, "main 62") {
		t.Errorf("item = %+v", it)
	}

	env.CVDVersion = func(path string) (int, error) {
		if path == "/db/daily.cld" {
			return 28000, nil
		}

		return 0, fs.ErrNotExist
	}

	if it := find(Collect(context.Background(), env), "ClamAV signatures"); it == nil || !strings.Contains(it.Value, "daily 28000") || it.Severity != Warn {
		t.Errorf("a database that only exists as .cld must be found, and the missing main flagged: %+v", it)
	}
}

func TestCleaningWithRulesIsHealthy(t *testing.T) {
	env := healthy()
	env.Cfg.Quarantine.Clean = true
	env.Cfg.App.SignaturesDir = t.TempDir()

	if err := os.MkdirAll(env.Cfg.CleanRulesDir(), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(env.Cfg.CleanRulesDir()+"/php.inject.n1zb", []byte("sed -i 's/x//' \"$1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := Collect(context.Background(), env)
	if r.Verdict != Protected || r.ExitCode() != 0 {
		t.Fatalf("verdict %s exit %d", r.Verdict, r.ExitCode())
	}

	var found bool

	for _, it := range r.Items {
		if it.Label == "Cleaning" {
			found = it.Value == "on, 1 rule"
		}
	}

	if !found {
		t.Fatalf("no \"on, 1 rule\" item in %+v", r.Items)
	}
}

func TestCleaningNamesTheRulesItCannotUse(t *testing.T) {
	env := healthy()
	env.Cfg.Quarantine.Clean = true
	env.Cfg.App.SignaturesDir = t.TempDir()

	if err := os.MkdirAll(env.Cfg.CleanRulesDir(), 0o755); err != nil {
		t.Fatal(err)
	}

	for name, body := range map[string]string{"perl.rule": "perl -pi -e 's/x//' \"$1\"\n", "good.rule": "sed -i 's/x//' \"$1\"\n"} {
		if err := os.WriteFile(env.Cfg.CleanRulesDir()+"/"+name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	it := find(Collect(context.Background(), env), "Cleaning")
	if it == nil || it.Severity != Warn || it.Value != "on, 1 rule, perl.rule cannot be used" {
		t.Fatalf("%+v", it)
	}
}
