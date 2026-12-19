package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The example config is what people copy. A list in YAML replaces the built-in
// one, so an example that lags behind the defaults quietly weakens them.
func TestExampleConfigMatchesTheBuiltInDefaults(t *testing.T) {
	raw, err := os.ReadFile("../../config.yaml.example")
	if err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(t.TempDir(), "config.yaml") // the loader picks the format from the extension
	if err := os.WriteFile(file, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := NewConfigManager(file)
	if err != nil {
		t.Fatalf("the example config does not load: %v", err)
	}

	got := m.GetConfig()

	want := &Config{}
	setDefaultConfig(want)

	for name, pair := range map[string][2][]string{
		"scanner.heuristic_exclude_paths":       {got.Scanner.HeuristicExcludePaths, want.Scanner.HeuristicExcludePaths},
		"monitor.burst_detection.exclude_paths": {got.Monitor.BurstDetection.ExcludePaths, want.Monitor.BurstDetection.ExcludePaths},
		"scanner.ignore_signatures":             {got.Scanner.IgnoreSignatures, want.Scanner.IgnoreSignatures},
		"scanner.scan_ignore_file_patterns":     {got.Scanner.ScanIgnoreFilePatterns, want.Scanner.ScanIgnoreFilePatterns},
		"scanner.enabled_heuristics":            {got.Scanner.EnabledHeuristics, want.Scanner.EnabledHeuristics},
		"updater.clamav_databases":              {got.Updater.ClamAVDatabases, want.Updater.ClamAVDatabases},
	} {
		a, b := slices.Clone(pair[0]), slices.Clone(pair[1])
		slices.Sort(a)
		slices.Sort(b)

		if !slices.Equal(a, b) {
			t.Errorf("%s differs from the built-in default:\n example: %q\n default: %q", name, pair[0], pair[1])
		}
	}
}
