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
