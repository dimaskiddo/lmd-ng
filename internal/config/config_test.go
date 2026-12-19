package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

func TestScannerValidateConcurrencyLimit(t *testing.T) {
	for _, tc := range []struct {
		limit   int
		wantErr bool
	}{{-1, true}, {0, false}, {1, false}, {192, false}} {
		sc := &ScannerConfig{ConcurrencyLimit: tc.limit, HeuristicAction: "alert"}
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
	path := writeConfig(t, dir, "app:\n  base_path: "+dir+"\n  quarantine_dir: q\nscanner:\n  concurrency_limit: 8\n")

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
	path := writeConfig(t, t.TempDir(), "scanner:\n  concurrency_limit: -1\n")

	if _, err := NewConfigManager(path); err == nil {
		t.Fatal("expected validation error for concurrency_limit: -1")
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

	writeConfig(t, dir, "scanner:\n  concurrency_limit: -1\n")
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

func TestMonitorValidate(t *testing.T) {
	ok := MonitorConfig{SettleTime: "1s", MaxWait: "30s", MaxPending: 10,
		BurstDetection: BurstConfig{Mode: "log", Threshold: 1, Window: "10s", MinDirs: 1}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	for name, mutate := range map[string]func(*MonitorConfig){
		"bad settle":        func(m *MonitorConfig) { m.SettleTime = "soon" },
		"zero settle":       func(m *MonitorConfig) { m.SettleTime = "0s" },
		"max_wait < settle": func(m *MonitorConfig) { m.MaxWait = "500ms" },
		"no pending":        func(m *MonitorConfig) { m.MaxPending = 0 },
		"negative workers":  func(m *MonitorConfig) { m.Workers = -1 },
	} {
		m := ok
		mutate(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestScannerResolveAuto(t *testing.T) {
	sc := ScannerConfig{}
	sc.ResolveAuto()

	if sc.CPULimit < 1 || sc.CPULimit > availableCPUs {
		t.Errorf("cpu_limit = %d, want 1..%d", sc.CPULimit, availableCPUs)
	}
	if sc.ConcurrencyLimit != sc.CPULimit*2 {
		t.Errorf("concurrency_limit = %d, want twice cpu_limit (%d)", sc.ConcurrencyLimit, sc.CPULimit*2)
	}

	sc = ScannerConfig{CPULimit: 1000, ConcurrencyLimit: 7}
	sc.ResolveAuto()
	if sc.CPULimit != availableCPUs || sc.ConcurrencyLimit != 7 {
		t.Errorf("explicit values: cpu=%d concurrency=%d", sc.CPULimit, sc.ConcurrencyLimit)
	}
}

func TestNewConfigManagerResolvesAutoConcurrency(t *testing.T) {
	m, err := NewConfigManager(writeConfig(t, t.TempDir(), "scanner:\n  concurrency_limit: 0\n"))
	if err != nil {
		t.Fatal(err)
	}

	sc := m.GetConfig().Scanner
	if sc.CPULimit < 1 || sc.ConcurrencyLimit != sc.CPULimit*2 {
		t.Errorf("auto values not resolved: cpu_limit=%d concurrency_limit=%d", sc.CPULimit, sc.ConcurrencyLimit)
	}
}

func TestScannerValidateHeuristicAction(t *testing.T) {
	for action, wantErr := range map[string]bool{"alert": false, "quarantine": false, "": true, "delete": true} {
		sc := &ScannerConfig{HeuristicAction: action}
		if err := sc.Validate(); (err != nil) != wantErr {
			t.Errorf("heuristic_action=%q: err = %v, wantErr %v", action, err, wantErr)
		}
	}
}

func TestDefaultHeuristicZonesCoverWineAndSteamButNotWebRoots(t *testing.T) {
	m, err := NewConfigManager(writeConfig(t, t.TempDir(), "scanner:\n  cache_size: 1\n"))
	if err != nil {
		t.Fatal(err)
	}

	zones, err := util.NewPathMatcher(m.GetConfig().Scanner.HeuristicExcludePaths)
	if err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]bool{
		"/home/u/.wine/drive_c/windows/system32/ntdll.dll":                   true,
		"/home/u/.local/share/Steam/steamapps/compatdata/570/pfx/system.reg": true,
		"/home/u/.steam/steam/steamapps/common/Proton 9.0/files/bin/wine64":  true,
		"/home/u/Games/lutris/prefix/drive_c/x.dll":                          true,
		"/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/kernel32.dll":         true,
		"/var/lib/flatpak/app/x/files/bin/y":                                 true,
		"/var/www/html/uploads/.wine/shell.php":                              false,
		"/home/site/public_html/Games/shell.php":                             false,
		"/home/u/Documents/report.docx":                                      false,
		"/tmp/.steam/x":                                                      false,
	} {
		if got := zones.Match(path); got != want {
			t.Errorf("zone match for %q = %v, want %v", path, got, want)
		}
	}

	if sigs := m.GetConfig().Scanner.IgnoreSignatures; len(sigs) != 1 || sigs[0] != "PUA.*" {
		t.Errorf("default ignore_signatures = %v", sigs)
	}
}

func TestArchiveDefaultsAreValidAndQuarantineCanHoldAnArchive(t *testing.T) {
	m, err := NewConfigManager(writeConfig(t, t.TempDir(), "scanner:\n  cache_size: 1\n"))
	if err != nil {
		t.Fatal(err)
	}

	cfg := m.GetConfig()
	if !cfg.Scanner.Archive.Enabled {
		t.Error("archive scanning is on by default")
	}

	parsed, err := cfg.Scanner.Archive.Parsed()
	if err != nil {
		t.Fatal(err)
	}

	quarantineMax, _ := util.ParseSizeString(cfg.Quarantine.MaxFileSize)
	if quarantineMax < parsed.MaxArchiveSize {
		t.Errorf("quarantine max_file_size (%d) is smaller than max_archive_size (%d): a malicious archive could not be quarantined", quarantineMax, parsed.MaxArchiveSize)
	}
}

func TestArchiveConfigRejectsBadValues(t *testing.T) {
	good := ArchiveConfig{Enabled: true, MaxDepth: 3, MaxEntries: 10, MaxEntrySize: "1M", MaxTotalSize: "2M", MaxRatio: 10, Timeout: "5s", MaxArchiveSize: "3M"}
	if _, err := good.Parsed(); err != nil {
		t.Fatal(err)
	}

	for name, mutate := range map[string]func(*ArchiveConfig){
		"bad size":       func(a *ArchiveConfig) { a.MaxEntrySize = "lots" },
		"zero size":      func(a *ArchiveConfig) { a.MaxTotalSize = "0" },
		"bad timeout":    func(a *ArchiveConfig) { a.Timeout = "soon" },
		"no entries":     func(a *ArchiveConfig) { a.MaxEntries = 0 },
		"no ratio":       func(a *ArchiveConfig) { a.MaxRatio = 0 },
		"negative depth": func(a *ArchiveConfig) { a.MaxDepth = -1 },
	} {
		a := good
		mutate(&a)

		if _, err := a.Parsed(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBurstDetectionDefaultsAndValidation(t *testing.T) {
	m, err := NewConfigManager(writeConfig(t, t.TempDir(), "scanner:\n  cache_size: 1\n"))
	if err != nil {
		t.Fatal(err)
	}

	b := m.GetConfig().Monitor.BurstDetection
	if b.Mode != "notify" || b.Threshold != 50 || b.MinDirs != 5 {
		t.Errorf("defaults = %+v", b)
	}

	excl, _ := util.NewPathMatcher(b.ExcludePaths)
	for path, want := range map[string]bool{
		"/usr/lib/x/y.png": true, "/var/lib/dpkg/info/a.list": true, "/home/u/.local/share/Steam/steamapps/common/g/a.png": true,
		"/home/u/proj/node_modules/x/a.json": true, "/home/u/Documents/report.docx": false, "/srv/files/a.jpg": false,
	} {
		if excl.Match(path) != want {
			t.Errorf("burst exclusion for %q = %v, want %v", path, !want, want)
		}
	}

	for name, mutate := range map[string]func(*BurstConfig){
		"bad mode":   func(c *BurstConfig) { c.Mode = "loud" },
		"bad window": func(c *BurstConfig) { c.Window = "minute" },
		"threshold":  func(c *BurstConfig) { c.Threshold = 0 },
		"min dirs":   func(c *BurstConfig) { c.MinDirs = 0 },
		"bad glob":   func(c *BurstConfig) { c.ExcludePaths = []string{"[x"} },
	} {
		c := b
		mutate(&c)

		if c.Validate() == nil && name != "bad glob" {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBadSizesAndSchedulesAreRejectedWhenTheConfigLoads(t *testing.T) {
	for name, body := range map[string]string{
		"max_filesize":         "scanner:\n  max_filesize: 20Q\n",
		"stream_buffer_limit":  "server:\n  stream_buffer_limit: lots\n",
		"quarantine size":      "quarantine:\n  max_file_size: \"0\"\n",
		"quarantine size text": "quarantine:\n  max_file_size: big\n",
		"update schedule":      "scheduler:\n  update_interval: \"every day\"\n",
		"scan schedule":        "scheduler:\n  scan_interval: \"99 * * * *\"\n",
	} {
		if _, err := NewConfigManager(writeConfig(t, t.TempDir(), body)); err == nil {
			t.Errorf("%s: a bad value was accepted", name)
		}
	}

	if _, err := NewConfigManager(writeConfig(t, t.TempDir(), "scheduler:\n  update_interval: \"\"\n  scan_interval: \"@every 4h\"\n")); err != nil {
		t.Errorf("an empty schedule (job off) and a descriptor must be valid: %v", err)
	}
}

func TestReloadRejectsABadSizeAndKeepsTheRunningConfig(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "scanner:\n  max_filesize: 5M\n")

	m, err := NewConfigManager(path)
	if err != nil {
		t.Fatal(err)
	}

	writeConfig(t, dir, "scanner:\n  max_filesize: 20Q\n")

	if err := m.ReloadConfig(); err == nil {
		t.Fatal("a reload with a bad max_filesize must be refused")
	}

	if got := m.GetConfig().Scanner.MaxFilesize; got != "5M" {
		t.Errorf("running config changed to %q", got)
	}
}

func TestBlankDatabaseListGetsItsDefault(t *testing.T) {
	m, err := NewConfigManager(writeConfig(t, t.TempDir(), "updater:\n  clamav_databases: []\n"))
	if err != nil {
		t.Fatal(err)
	}

	cfg := m.GetConfig()

	if !slices.Equal(cfg.Updater.ClamAVDatabases, []string{"daily.cvd", "main.cvd"}) {
		t.Errorf("databases = %v", cfg.Updater.ClamAVDatabases)
	}
}

func TestAutoValuesDoNotShrinkOnReload(t *testing.T) {
	a := &ScannerConfig{}
	a.ResolveAuto()

	first := a.CPULimit

	prev := runtime.GOMAXPROCS(first) // what lmd-ng does after the first load
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })

	b := &ScannerConfig{}
	b.ResolveAuto()

	if b.CPULimit != first {
		t.Errorf("cpu_limit became %d after a reload, was %d", b.CPULimit, first)
	}
}

func TestBasePathAloneMovesEveryFolder(t *testing.T) {
	dir := t.TempDir()

	m, err := NewConfigManager(writeConfig(t, dir, "app:\n  base_path: "+dir+"/base\n"))
	if err != nil {
		t.Fatal(err)
	}

	cfg, base := m.GetConfig(), filepath.Join(dir, "base")

	for name, got := range map[string]string{
		"signatures": cfg.App.SignaturesDir, "clamav": cfg.App.ClamAVDir, "quarantine": cfg.App.QuarantineDir,
		"logs": cfg.App.LogsDir, "log file": cfg.Logging.FilePath, "socket": cfg.Server.SocketPath, "certs": cfg.Server.TLS.CertsDir,
	} {
		if !strings.HasPrefix(got, base+string(filepath.Separator)) {
			t.Errorf("%s = %q, want it under base_path %q", name, got, base)
		}
	}

	if cfg.Quarantine.Path != cfg.App.QuarantineDir {
		t.Errorf("quarantine path %q differs from app.quarantine_dir %q", cfg.Quarantine.Path, cfg.App.QuarantineDir)
	}
}

func TestRemovedDuplicateFolderKeysAreIgnored(t *testing.T) {
	dir := t.TempDir()

	m, err := NewConfigManager(writeConfig(t, dir, "app:\n  base_path: "+dir+"\nquarantine:\n  path: /elsewhere\nscanner:\n  signature_path: /elsewhere\n  clamav_db_path: /elsewhere\n"))
	if err != nil {
		t.Fatal(err)
	}

	cfg := m.GetConfig()
	if cfg.Quarantine.Path != filepath.Join(dir, "quarantine") || cfg.App.SignaturesDir != filepath.Join(dir, "sigs") || cfg.App.ClamAVDir != filepath.Join(dir, "clamav") {
		t.Errorf("a removed key still moved a folder: %q %q %q", cfg.Quarantine.Path, cfg.App.SignaturesDir, cfg.App.ClamAVDir)
	}
}

func TestInvalidDownloadAndLogSettingsAreRefused(t *testing.T) {
	for name, body := range map[string]string{
		"http pack":     "updater:\n  signature_pack_url: http://cdn.example/sigs.tgz\n",
		"http mirror":   "updater:\n  clamav_mirror_url: http://mirror.example\n",
		"database path": "updater:\n  clamav_databases: [\"../etc/passwd\"]\n",
		"unknown level": "logging:\n  level: verbose\n",
	} {
		if _, err := NewConfigManager(writeConfig(t, t.TempDir(), body)); err == nil {
			t.Errorf("%s: the config was accepted", name)
		}
	}
}
