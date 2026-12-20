package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// useConfig writes body as config.yaml ({dir} stands for its folder), makes it
// the config in use, and puts the previous one back when the test ends.
func useConfig(t *testing.T, body string) (cfgPath string) {
	t.Helper()

	dir := t.TempDir()
	cfgPath = filepath.Join(dir, "config.yaml")

	if err := os.WriteFile(cfgPath, []byte(strings.ReplaceAll(body, "{dir}", dir)), 0o600); err != nil {
		t.Fatal(err)
	}

	saved := cfgMgr

	t.Cleanup(func() { cfgMgr = saved })

	mgr, err := config.NewConfigManager(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cfgMgr = mgr

	return cfgPath
}

// captureStdout returns what fn printed to standard output.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	saved := os.Stdout
	os.Stdout = w

	defer func() { os.Stdout = saved }()

	fn()

	w.Close()

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	return string(out)
}

func TestReadSecretRefusesInputThatIsNotATerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	defer r.Close()
	defer w.Close()

	if _, err := w.WriteString("secret123\n"); err != nil {
		t.Fatal(err)
	}

	saved := os.Stdin
	os.Stdin = r

	defer func() { os.Stdin = saved }()

	if _, err := readSecret("Password: "); !errors.Is(err, errNotTerminal) {
		t.Fatalf("err = %v, want errNotTerminal", err)
	}
}

func TestConfigSetFailsAndLeavesTheFileAlone(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no password is set", []string{"logging.level", "debug"}},
		{"unknown setting", []string{"logging.nope", "x"}},
		{"group of settings", []string{"logging", "x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := useConfig(t, "app:\n  base_path: {dir}\nlogging:\n  level: info\n")
			body, _ := os.ReadFile(cfgPath)

			cmd := configSetCmd()

			if err := cmd.RunE(cmd, tc.args); !errors.Is(err, errReported) {
				t.Fatalf("err = %v, want the failure already shown in the report", err)
			}

			if after, _ := os.ReadFile(cfgPath); !bytes.Equal(after, body) {
				t.Errorf("config.yaml changed:\n%s", after)
			}

			if config.PasswordSet(config.PasswordFile(cfgPath)) {
				t.Error("a password record appeared")
			}
		})
	}
}

const lockedConfig = `app:
  base_path: {dir}
  quarantine_dir: {dir}/q
quarantine:
  enabled: true
  enable_encryption: true
  encryption_key: old-key-123
  max_file_size: 1M
`

// quarantineOne puts one file into quarantine with the config in use.
func quarantineOne(t *testing.T) {
	t.Helper()

	cfg := cfgMgr.GetConfig()

	if err := os.MkdirAll(cfg.Quarantine.Path, 0o700); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(t.TempDir(), "evil.php")
	if err := os.WriteFile(victim, []byte("<?php evil();"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := quarantine.NewQuarantineManager(&cfg.Quarantine).Quarantine(context.Background(), victim, "test", "test"); err != nil {
		t.Fatal(err)
	}
}

func TestLockedByKeyCountsEncryptedFilesOnly(t *testing.T) {
	useConfig(t, lockedConfig)

	if n, err := lockedByKey(cfgMgr.GetConfig()); err != nil || n != 0 {
		t.Fatalf("empty quarantine: n = %d, err = %v", n, err)
	}

	quarantineOne(t)

	if n, err := lockedByKey(cfgMgr.GetConfig()); err != nil || n != 1 {
		t.Fatalf("one encrypted file: n = %d, err = %v", n, err)
	}

	useConfig(t, strings.Replace(lockedConfig, "enable_encryption: true", "enable_encryption: false", 1))
	quarantineOne(t)

	if n, err := lockedByKey(cfgMgr.GetConfig()); err != nil || n != 0 {
		t.Fatalf("one plain file: n = %d, err = %v", n, err)
	}
}

func TestConfigSetRefusesAKeyChangeWhileFilesAreLocked(t *testing.T) {
	cfgPath := useConfig(t, lockedConfig)
	quarantineOne(t)

	body, _ := os.ReadFile(cfgPath)
	cmd := configSetCmd()

	out := captureStdout(t, func() {
		if err := cmd.RunE(cmd, []string{"quarantine.encryption_key", "new-key-456"}); !errors.Is(err, errReported) {
			t.Errorf("err = %v, want the failure already shown in the report", err)
		}
	})

	if !strings.Contains(out, "locked with the current key") || !strings.Contains(out, "--force") {
		t.Errorf("the report does not explain the refusal:\n%s", out)
	}

	if after, _ := os.ReadFile(cfgPath); !bytes.Equal(after, body) {
		t.Errorf("config.yaml changed:\n%s", after)
	}
}

func TestConfigGetShowsOneSettingAndSaysWhereItComesFrom(t *testing.T) {
	env := newCLIEnv(t, "logging:\n  level: debug\n")

	r, err := env.reportOf(t, "config", "get", "logging.level")
	if err != nil {
		t.Fatal(err)
	}

	if it := find(t, r, "logging.level"); it.Value != "debug" || it.Severity != status.Good {
		t.Errorf("a setting in the file: %+v", it)
	}

	r, err = env.reportOf(t, "config", "get", "logging.max_backups")
	if err != nil {
		t.Fatal(err)
	}

	if it := find(t, r, "logging.max_backups"); it.Severity != status.Note || !strings.Contains(it.Why, "Built-in default") {
		t.Errorf("a default: %+v", it)
	}
}

func TestConfigGetOfAGroupHidesSecrets(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "config", "get", "quarantine")
	if err != nil {
		t.Fatal(err)
	}

	if got := find(t, r, "quarantine.encryption_key").Value; got != "(hidden)" {
		t.Errorf("the encryption key shows as %q", got)
	}

	if len(r.Items) < 3 {
		t.Errorf("a group lists %d settings, want all of them", len(r.Items))
	}

	for _, it := range r.Items {
		if strings.Contains(it.Value, "test-key-123") {
			t.Errorf("%s leaks the key: %q", it.Label, it.Value)
		}
	}
}

func TestConfigGetOfAnUnknownSettingNamesTheGroups(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "config", "get", "logging.nope")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want the reported failure", err)
	}

	if it := find(t, r, "logging.nope"); it.Value != "not a setting" || !strings.Contains(it.Why, "The groups are") {
		t.Errorf("item = %+v", it)
	}
}

func TestConfigSetWithNoPasswordSetLeavesTheFileAlone(t *testing.T) {
	env := newCLIEnv(t, "")
	before, _ := os.ReadFile(env.cfgPath)

	r, err := env.reportOf(t, "config", "set", "logging.level", "debug")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want the reported failure", err)
	}

	if it := find(t, r, "logging.level"); it.Fix != "sudo lmd-ng config set-password" {
		t.Errorf("fix = %q, want the way to set a password", it.Fix)
	}

	if after, _ := os.ReadFile(env.cfgPath); !bytes.Equal(after, before) {
		t.Errorf("config.yaml changed:\n%s", after)
	}
}

func TestConfigSetWithADamagedPasswordFileSaysSo(t *testing.T) {
	env := newCLIEnv(t, "")

	if err := os.WriteFile(config.PasswordFile(env.cfgPath), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "config", "set", "logging.level", "debug")
	if !errors.Is(err, errReported) || !strings.Contains(find(t, r, "logging.level").Why, "damaged") {
		t.Errorf("err = %v, items %+v; want the damaged file named", err, r.Items)
	}
}

func TestConfigPasswordCommandsNeedATerminal(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "config", "set-password")
	if !errors.Is(err, errReported) || !strings.Contains(find(t, r, "Password").Why, "terminal") {
		t.Fatalf("set-password: %v, %+v", err, r.Items)
	}

	if config.PasswordSet(config.PasswordFile(env.cfgPath)) {
		t.Error("a password record appeared without a terminal")
	}

	if err := config.SetPassword(config.PasswordFile(env.cfgPath), "correct horse battery"); err != nil {
		t.Fatal(err)
	}

	r, err = env.reportOf(t, "config", "set-password")
	if !errors.Is(err, errReported) || find(t, r, "Password").Value != "not changed" {
		t.Errorf("set-password with one set: %v, %+v", err, r.Items)
	}

	if _, err := env.reportOf(t, "config", "reset-password"); !errors.Is(err, errReported) {
		t.Errorf("reset-password with no terminal: %v", err)
	}
}

func TestMaskValueAndChangeText(t *testing.T) {
	for _, tc := range []struct {
		in   config.Setting
		want string
	}{
		{config.Setting{Value: ""}, "(empty)"},
		{config.Setting{Value: "x", Secret: true}, "(hidden)"},
		{config.Setting{Value: "x"}, "x"},
	} {
		if got := maskValue(tc.in); got != tc.want {
			t.Errorf("maskValue(%+v) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if got := changeText(config.Change{Old: "", New: "debug"}); got != "(empty) → debug" {
		t.Errorf("changeText = %q", got)
	}

	if got := changeText(config.Change{Old: "oldvalue", New: "newvalue", Secret: true}); strings.Contains(got, "value") {
		t.Errorf("a secret change shows %q", got)
	}
}

func TestSentenceAndConfigError(t *testing.T) {
	if got := sentence("value must be positive"); got != "Value must be positive." {
		t.Errorf("sentence = %q", got)
	}

	if got := sentence(""); got != "" {
		t.Errorf("sentence of nothing = %q", got)
	}

	for _, tc := range []struct {
		err      error
		contains string
	}{
		{config.ErrSection, "is a group of settings"},
		{os.ErrPermission, "sudo"},
		{config.ErrUnknownKey, "no setting called"},
	} {
		if got := configError(tc.err, "x"); !strings.Contains(got.Error()+hintFix(got), tc.contains) {
			t.Errorf("configError(%v) = %v", tc.err, got)
		}
	}

	plain := errors.New("disk full")
	if got := configError(plain, "x"); got != plain {
		t.Errorf("another error was changed: %v", got)
	}
}

func hintFix(err error) string {
	var h hintError
	if errors.As(err, &h) {
		return h.fix
	}

	return ""
}

// quarantineInEnv puts one encrypted file into the quarantine of this install.
func quarantineInEnv(t *testing.T, env *cliEnv) {
	t.Helper()

	saved := cfgMgr

	mgr, err := config.NewConfigManager(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cfgMgr = mgr

	t.Cleanup(func() { cfgMgr = saved })

	quarantineOne(t)
}

func TestConfigSetOfTheEncryptionKeyWithLockedFilesIsRefusedWithoutForce(t *testing.T) {
	env := newCLIEnv(t, "")
	quarantineInEnv(t, env)

	before, _ := os.ReadFile(env.cfgPath)

	r, err := env.reportOf(t, "config", "set", "quarantine.encryption_key", "new-key-456")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want the reported failure", err)
	}

	if it := find(t, r, "quarantine.encryption_key"); !strings.Contains(it.Why, "locked with the current key") || !strings.Contains(it.Fix, "--force") {
		t.Errorf("item = %+v", it)
	}

	if after, _ := os.ReadFile(env.cfgPath); !bytes.Equal(after, before) {
		t.Errorf("config.yaml changed:\n%s", after)
	}
}
