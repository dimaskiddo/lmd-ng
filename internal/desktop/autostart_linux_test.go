package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnableAndDisableWriteTheAutostartEntry(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)

	path, err := Enable("/usr/bin/lmd-ng", []string{"desktop", "--socket", "/etc/lmd-ng/a.sock"})
	if err != nil {
		t.Fatal(err)
	}

	if want := filepath.Join(cfg, "autostart", entryName); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}

	body, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(body), "Exec=/usr/bin/lmd-ng desktop --socket /etc/lmd-ng/a.sock") {
		t.Fatalf("entry = %q err=%v", body, err)
	}

	if _, err := Disable(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("entry still there: %v", err)
	}

	if _, err := Disable(); err != nil {
		t.Fatalf("Disable twice must be harmless: %v", err)
	}
}

func TestEnableFallsBackToTheHomeConfigFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", home)

	path, err := Enable("/usr/bin/lmd-ng", []string{"desktop"})
	if err != nil {
		t.Fatal(err)
	}

	if want := filepath.Join(home, ".config", "autostart", entryName); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
}
