package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestScannerValidateConcurrencyLimit(t *testing.T) {
	for _, tc := range []struct {
		limit   int
		wantErr bool
	}{{0, true}, {-1, true}, {1, false}, {192, false}} {
		sc := &ScannerConfig{ConcurrencyLimit: tc.limit}
		if err := sc.Validate(); (err != nil) != tc.wantErr {
			t.Errorf("concurrency_limit=%d: err = %v, wantErr %v", tc.limit, err, tc.wantErr)
		}
	}
}

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()

	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestNewConfigManagerResolvesRelativePathsAgainstBasePath(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "app:\n  base_path: "+dir+"\nquarantine:\n  path: q\nscanner:\n  concurrency_limit: 8\n")

	m, err := NewConfigManager(path)
	if err != nil {
		t.Fatal(err)
	}

	cfg := m.GetConfig()
	if want := filepath.Join(dir, "q"); cfg.Quarantine.Path != want {
		t.Errorf("quarantine path = %q, want %q", cfg.Quarantine.Path, want)
	}

	if !slices.Contains(cfg.Monitor.ExcludeDirs, cfg.Quarantine.Path) {
		t.Errorf("quarantine dir %q missing from exclude dirs %v", cfg.Quarantine.Path, cfg.Monitor.ExcludeDirs)
	}
}

func TestNewConfigManagerRejectsInvalidConfig(t *testing.T) {
	path := writeConfig(t, t.TempDir(), "scanner:\n  concurrency_limit: 0\n")

	if _, err := NewConfigManager(path); err == nil {
		t.Fatal("expected validation error for concurrency_limit: 0")
	}
}

func TestNewConfigManagerMissingExplicitFileFails(t *testing.T) {
	if _, err := NewConfigManager(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("an explicit --config that does not exist must be an error")
	}
}

func TestReloadConfigAppliesAndKeepsOldOnError(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "scanner:\n  concurrency_limit: 8\n")

	m, err := NewConfigManager(path)
	if err != nil {
		t.Fatal(err)
	}

	writeConfig(t, dir, "scanner:\n  concurrency_limit: 16\n")
	if err := m.ReloadConfig(); err != nil {
		t.Fatal(err)
	}
	if got := m.GetConfig().Scanner.ConcurrencyLimit; got != 16 {
		t.Fatalf("concurrency_limit after reload = %d, want 16", got)
	}

	writeConfig(t, dir, "scanner:\n  concurrency_limit: 0\n")
	if err := m.ReloadConfig(); err == nil {
		t.Fatal("expected reload to reject invalid config")
	}
	if got := m.GetConfig().Scanner.ConcurrencyLimit; got != 16 {
		t.Fatalf("invalid reload replaced the running config: %d", got)
	}
}

func TestReloadAndStartupAgreeOnDefaults(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "scanner:\n  concurrency_limit: 8\n")

	m, err := NewConfigManager(path)
	if err != nil {
		t.Fatal(err)
	}

	before := *m.GetConfig()
	if err := m.ReloadConfig(); err != nil {
		t.Fatal(err)
	}

	after := m.GetConfig()
	if before.App.SignaturesDir != after.App.SignaturesDir || before.Logging.FilePath != after.Logging.FilePath ||
		before.Server.SocketPath != after.Server.SocketPath {
		t.Fatalf("reload changed derived defaults:\nbefore %+v\nafter  %+v", before.App, after.App)
	}
}

func TestServerEndpoint(t *testing.T) {
	s := ServerConfig{SocketPath: "/run/x.sock", Address: "127.0.0.1:1"}

	s.Network = "tcp"
	if n, a := s.Endpoint(); n != "tcp" || a != "127.0.0.1:1" {
		t.Errorf("tcp: got %s %s", n, a)
	}

	s.Network = "unix"
	if n, a := s.Endpoint(); n != "unix" || a != "/run/x.sock" {
		t.Errorf("unix: got %s %s", n, a)
	}

	s.Network = ""
	n, _ := s.Endpoint()
	if want := map[bool]string{true: "tcp", false: "unix"}[runtime.GOOS == "windows"]; n != want {
		t.Errorf("default network = %s, want %s", n, want)
	}
}
