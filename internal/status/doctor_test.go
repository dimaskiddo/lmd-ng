package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
)

// doctorEnv returns a healthy Env whose folders and certificates are real.
func doctorEnv(t *testing.T) (Env, DoctorEnv) {
	t.Helper()

	env := healthy()
	root := t.TempDir()

	env.Cfg.App.BasePath = root
	env.Cfg.Quarantine.Path = filepath.Join(root, "q")
	env.Cfg.Quarantine.MaxFileSize = "10M"
	env.Cfg.App.SignaturesDir = filepath.Join(root, "sigs")
	env.Cfg.Server.TLS.AutoCert = true
	env.Cfg.Server.TLS.CertsDir = filepath.Join(root, "certs")

	for _, d := range []string{env.Cfg.Quarantine.Path, env.Cfg.App.SignaturesDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := protocol.EnsureCerts(env.Cfg); err != nil {
		t.Fatal(err)
	}

	return env, DoctorEnv{
		ConfigFile: "/etc/lmd-ng/config.yaml",
		ProbeScan:  func(context.Context) (time.Duration, error) { return 12 * time.Millisecond, nil },
		FreeBytes:  func(string) (uint64, bool) { return 50 << 30, true },
	}
}

func TestDoctorOnAHealthySetupHasNothingToFix(t *testing.T) {
	env, doc := doctorEnv(t)

	r := Doctor(context.Background(), env, doc)
	if r.ExitCode() != 0 {
		for _, it := range r.Items {
			if it.Severity == Warn || it.Severity == Fail {
				t.Errorf("unexpected %s: %s = %s (%s)", it.Severity, it.Label, it.Value, it.Why)
			}
		}
	}

	for _, label := range []string{"Config file", "Base folder", "Quarantine folder", "Certificates", "Space for quarantine", "Test scan"} {
		if it := find(r, label); it == nil || it.Severity != Good {
			t.Errorf("%s = %+v, want a passing check", label, it)
		}
	}

	if it := find(r, "Alerts"); it == nil || it.Severity != Note {
		t.Errorf("without --test-notify alerts are not tested: %+v", it)
	}
}

func TestDoctorFindsRealProblemsAndSaysHowToFixThem(t *testing.T) {
	t.Run("private key readable by others", func(t *testing.T) {
		env, doc := doctorEnv(t)
		_, keyFile, _ := protocol.ServerCertPaths(env.Cfg)
		os.Chmod(keyFile, 0o644)

		it := find(Doctor(context.Background(), env, doc), "Server key")
		if it == nil || it.Severity != Warn || it.Fix != "sudo chmod 600 "+keyFile {
			t.Errorf("item = %+v", it)
		}
	})

	t.Run("missing certificate", func(t *testing.T) {
		env, doc := doctorEnv(t)
		certFile, _, _ := protocol.ServerCertPaths(env.Cfg)
		os.Remove(certFile)

		it := find(Doctor(context.Background(), env, doc), "Server certificate")
		if it == nil || it.Severity != Warn || it.Fix == "" {
			t.Errorf("item = %+v", it)
		}
	})

	t.Run("folder that cannot be written", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can write anywhere")
		}

		env, doc := doctorEnv(t)
		os.Chmod(env.Cfg.Quarantine.Path, 0o500)
		t.Cleanup(func() { os.Chmod(env.Cfg.Quarantine.Path, 0o700) })

		it := find(Doctor(context.Background(), env, doc), "Quarantine folder")
		if it == nil || it.Severity != Warn || it.Fix == "" {
			t.Errorf("item = %+v", it)
		}
	})

	t.Run("low disk space", func(t *testing.T) {
		env, doc := doctorEnv(t)
		doc.FreeBytes = func(string) (uint64, bool) { return 50 << 20, true }

		it := find(Doctor(context.Background(), env, doc), "Space for quarantine")
		if it == nil || it.Severity != Warn {
			t.Errorf("item = %+v", it)
		}
	})

	t.Run("test scan fails", func(t *testing.T) {
		env, doc := doctorEnv(t)
		doc.ProbeScan = func(context.Context) (time.Duration, error) { return 0, context.DeadlineExceeded }

		r := Doctor(context.Background(), env, doc)
		it := find(r, "Test scan")

		if it == nil || it.Severity != Fail || it.Why == "" || r.Verdict != PartlyProtected {
			t.Errorf("item = %+v verdict %s", it, r.Verdict)
		}
	})

	t.Run("test scan is skipped when the server is down", func(t *testing.T) {
		env, doc := doctorEnv(t)
		env.DBS = fakeDBS{pingErr: errors.New("connection refused")}

		if find(Doctor(context.Background(), env, doc), "Test scan") != nil {
			t.Error("a scan cannot be tested without a server; the report already says it is down")
		}
	})
}

func TestDoctorSaysSoWhenNoAlertChannelIsSetUp(t *testing.T) {
	env, doc := doctorEnv(t)
	sent := false
	doc.SendTest = func(context.Context) error { sent = true; return nil }

	it := find(Doctor(context.Background(), env, doc), "Alerts")
	if it == nil || it.Severity != Warn || !strings.Contains(it.Value, "no alert channel") || it.Fix == "" {
		t.Errorf("item = %+v", it)
	}

	if sent {
		t.Error("a test message must not be reported as sent when no channel exists")
	}
}

func TestDoctorTestMessage(t *testing.T) {
	env, doc := doctorEnv(t)
	env.Cfg.Notification.Slack = config.SlackNotificationConfig{Enabled: true, WebhookURL: "https://hooks.example/x"}

	doc.SendTest = func(context.Context) error { return nil }
	if it := find(Doctor(context.Background(), env, doc), "Alerts"); it == nil || it.Severity != Good {
		t.Errorf("delivered: %+v", it)
	}

	doc.SendTest = func(context.Context) error { return errors.New("smtp: auth failed") }

	it := find(Doctor(context.Background(), env, doc), "Alerts")
	if it == nil || it.Severity != Warn || it.Detail != "smtp: auth failed" || it.Fix == "" {
		t.Errorf("failed: %+v", it)
	}
}

func TestHumanBytes(t *testing.T) {
	for in, want := range map[uint64]string{512: "512 B", 2048: "2.0 KiB", 5 << 20: "5.0 MiB", 50 << 30: "50.0 GiB"} {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestDoctorSaysWhetherConfigChangesHaveAPassword(t *testing.T) {
	env, doc := doctorEnv(t)

	if it := find(Doctor(context.Background(), env, doc), "Config changes"); it == nil || it.Severity != Note || !strings.Contains(it.Value, "config set-password") {
		t.Errorf("without a password: %+v", it)
	}

	doc.ConfigPassword = true

	if it := find(Doctor(context.Background(), env, doc), "Config changes"); it == nil || it.Severity != Good {
		t.Errorf("with a password: %+v", it)
	}
}

func TestDoctorWarnsWhenOtherUsersCanChangeTheConfigFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes mean nothing on Windows")
	}

	env, doc := doctorEnv(t)
	doc.ConfigFile = filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(doc.ConfigFile, []byte("logging:\n  level: info\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if it := find(Doctor(context.Background(), env, doc), "Config file access"); it != nil {
		t.Errorf("private file: unexpected %+v", it)
	}

	if err := os.Chmod(doc.ConfigFile, 0o666); err != nil {
		t.Fatal(err)
	}

	it := find(Doctor(context.Background(), env, doc), "Config file access")
	if it == nil || it.Severity != Warn || !strings.Contains(it.Fix, "chmod go-w") {
		t.Errorf("writable file: %+v", it)
	}
}
