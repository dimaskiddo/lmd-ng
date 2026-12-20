package scanner

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestNormalizeScanIgnorePatterns(t *testing.T) {
	tests := []struct {
		name   string
		input  []string
		expect []string
	}{
		{
			name:   "nil input",
			input:  nil,
			expect: nil,
		},
		{
			name:   "empty input",
			input:  []string{},
			expect: nil,
		},
		{
			name:   "bare extension shorthand",
			input:  []string{".log", ".tmp"},
			expect: []string{"*.log", "*.tmp"},
		},
		{
			name:   "glob pattern passed through",
			input:  []string{"*.bak", "access_log*"},
			expect: []string{"*.bak", "access_log*"},
		},
		{
			name:   "mixed shorthand and glob",
			input:  []string{".log", "*.tmp", "core.*"},
			expect: []string{"*.log", "*.tmp", "core.*"},
		},
		{
			name:   "empty strings filtered",
			input:  []string{".log", "", "  ", ".tmp"},
			expect: []string{"*.log", "*.tmp"},
		},
		{
			name:   "bracket glob passed through",
			input:  []string{"[a-z].log"},
			expect: []string{"[a-z].log"},
		},
		{
			name:   "question mark glob passed through",
			input:  []string{"file?.log"},
			expect: []string{"file?.log"},
		},
		{
			name:   "office temp lock pattern",
			input:  []string{"~$*"},
			expect: []string{"~$*"},
		},
		{
			name:   "all empty results in nil",
			input:  []string{"", "  "},
			expect: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeScanIgnorePatterns(tc.input)
			if tc.expect == nil {
				if got != nil {
					t.Errorf("expected nil, got %v", got)
				}
				return
			}
			if len(got) != len(tc.expect) {
				t.Errorf("expected %d patterns, got %d: %v", len(tc.expect), len(got), got)
				return
			}
			for i := range got {
				if got[i] != tc.expect[i] {
					t.Errorf("pattern[%d]: expected %q, got %q", i, tc.expect[i], got[i])
				}
			}
		})
	}
}

// helperWalker creates a minimal Walker with the given scan_ignore patterns
// for testing ApplyFilters without needing a full config setup.
func helperWalker(t *testing.T, patterns []string) *Walker {
	t.Helper()
	cfg := &config.Config{}
	cfg.Scanner.MaxFilesize = "0"
	cfg.Scanner.MinFilesize = 0
	cfg.Scanner.IgnoreRoot = false
	cfg.Scanner.ScanIgnoreFilePatterns = patterns

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatalf("NewWalker failed: %v", err)
	}
	return w
}

// createTempFile creates a regular temp file and returns its path + FileInfo.
func createTempFile(t *testing.T, dir, name string) (string, os.FileInfo) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("test"), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	return path, info
}

func TestApplyFilters_ScanIgnore_ExtensionShorthand(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, []string{".log"})
	path, info := createTempFile(t, dir, "app.log")

	called := false
	err := w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("ApplyFilters error: %v", err)
	}
	if called {
		t.Error("expected callback NOT called (file should be excluded)")
	}
}

func TestApplyFilters_ScanIgnore_GlobPattern(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, []string{"access_log*"})
	path, info := createTempFile(t, dir, "access_log.2024-01-01")

	called := false
	err := w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("ApplyFilters error: %v", err)
	}
	if called {
		t.Error("expected callback NOT called (file should be excluded)")
	}
}

func TestApplyFilters_ScanIgnore_NoMatch(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, []string{"*.log"})
	path, info := createTempFile(t, dir, "app.sh")

	called := false
	err := w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("ApplyFilters error: %v", err)
	}
	if !called {
		t.Error("expected callback called (file should NOT be excluded)")
	}
}

func TestApplyFilters_ScanIgnore_EmptyList(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, nil)
	path, info := createTempFile(t, dir, "app.log")

	called := false
	err := w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("ApplyFilters error: %v", err)
	}
	if !called {
		t.Error("expected callback called (no patterns = no exclusion)")
	}
}

func TestApplyFilters_ScanIgnore_MultiplePatterns(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, []string{".log", ".tmp", ".bak"})

	// Test .bak matches third pattern
	path, info := createTempFile(t, dir, "backup.bak")
	called := false
	_ = w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if called {
		t.Error("expected backup.bak to be excluded by .bak pattern")
	}

	// Test .tmp matches second pattern
	path2, info2 := createTempFile(t, dir, "cache.tmp")
	called = false
	_ = w.ApplyFilters(context.Background(), path2, info2, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if called {
		t.Error("expected cache.tmp to be excluded by .tmp pattern")
	}
}

func TestApplyFilters_ScanIgnore_FilenameOnly(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, []string{".log"})

	// File is in /subdir/app.log — should match on basename only
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	path, info := createTempFile(t, subDir, "app.log")
	called := false
	_ = w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if called {
		t.Error("expected app.log in subdirectory to be excluded")
	}
}

func TestApplyFilters_ScanIgnore_OfficeTemp(t *testing.T) {
	dir := t.TempDir()
	w := helperWalker(t, []string{"~$*"})

	path, info := createTempFile(t, dir, "~$document.docx")
	called := false
	_ = w.ApplyFilters(context.Background(), path, info, func(p string, i os.FileInfo) error {
		called = true
		return nil
	})
	if called {
		t.Error("expected ~$document.docx to be excluded")
	}
}

func TestApplyFilters_ScanIgnore_DefaultsApplied(t *testing.T) {
	// Test that the default config includes scan_ignore patterns
	cfg := &config.Config{}
	cfg.Scanner.MaxFilesize = "0"
	cfg.Scanner.MinFilesize = 0
	cfg.Scanner.IgnoreRoot = false
	// Don't set ScanIgnoreFilePatterns — rely on defaults from setDefaultConfig
	// But since we're not calling setDefaultConfig here, test that empty patterns = no exclusion
	cfg.Scanner.ScanIgnoreFilePatterns = []string{}

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatalf("NewWalker failed: %v", err)
	}

	if len(w.scanIgnore) != 0 {
		t.Errorf("expected empty scanIgnore with empty config, got %d patterns", len(w.scanIgnore))
	}
}

func writeTree(t *testing.T, root string, files ...string) {
	t.Helper()

	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func walked(t *testing.T, maxDepth int, root string) []string {
	t.Helper()

	cfg := &config.Config{}
	cfg.Scanner.MaxDepth = maxDepth

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	err = w.Walk(context.Background(), root, func(p string, _ os.FileInfo) error {
		rel, _ := filepath.Rel(root, p)
		got = append(got, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	sort.Strings(got)
	return got
}

// max_depth N must behave like `find -maxdepth N`: entries directly in the
// root are depth 1.
func TestWalkMaxDepthMatchesFind(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "f0", "a/f1", "a/b/f2")

	cases := map[int][]string{
		0: {"a/b/f2", "a/f1", "f0"},
		1: {"f0"},
		2: {"a/f1", "f0"},
		3: {"a/b/f2", "a/f1", "f0"},
	}

	for depth, want := range cases {
		if got := walked(t, depth, root); !reflect.DeepEqual(got, want) {
			t.Errorf("max_depth=%d: got %v, want %v", depth, got, want)
		}
	}
}

func TestNewWalkerRejectsMalformedScanIgnorePattern(t *testing.T) {
	cfg := &config.Config{}
	cfg.Scanner.ScanIgnoreFilePatterns = []string{"[unclosed"}

	if _, err := NewWalker(cfg); err == nil {
		t.Fatal("a malformed scan_ignore pattern must be reported, not silently never match")
	}
}

func walkerFor(t *testing.T, mutate func(*config.Config)) *Walker {
	t.Helper()

	cfg := &config.Config{}
	mutate(cfg)

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return w
}

func walkAll(t *testing.T, w *Walker, root string) []string {
	t.Helper()

	var got []string
	err := w.Walk(context.Background(), root, func(p string, _ os.FileInfo) error {
		rel, _ := filepath.Rel(root, p)
		got = append(got, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	sort.Strings(got)
	return got
}

func TestWalkSizeLimitsAndEmptyFiles(t *testing.T) {
	root := t.TempDir()
	for name, size := range map[string]int{"empty": 0, "small": 10, "big": 5000} {
		os.WriteFile(filepath.Join(root, name), bytes.Repeat([]byte("a"), size), 0o644)
	}

	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   []string
	}{
		{"no limits", func(*config.Config) {}, []string{"big", "empty", "small"}},
		{"min_filesize skips the empty file", func(c *config.Config) { c.Scanner.MinFilesize = 1 }, []string{"big", "small"}},
		{"max_filesize skips the big file", func(c *config.Config) { c.Scanner.MaxFilesize = "1K" }, []string{"empty", "small"}},
		{"both", func(c *config.Config) { c.Scanner.MinFilesize = 11; c.Scanner.MaxFilesize = "1K" }, []string{}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := walkAll(t, walkerFor(t, c.mutate), root)
			if len(got) == 0 && len(c.want) == 0 {
				return
			}

			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestWalkRegexAndExcludedDirectories(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "a.php", "b.txt", "skip/c.php", "keep/d.php", "keep/e.log")

	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   []string
	}{
		{"include regex", func(c *config.Config) { c.Scanner.IncludeRegex = `\.php$` }, []string{"a.php", "keep/d.php", "skip/c.php"}},
		{"exclude regex", func(c *config.Config) { c.Scanner.ExcludeRegex = `\.(txt|log)$` }, []string{"a.php", "keep/d.php", "skip/c.php"}},
		{"both", func(c *config.Config) { c.Scanner.IncludeRegex = `\.php$`; c.Scanner.ExcludeRegex = `/skip/` }, []string{"a.php", "keep/d.php"}},
		{"excluded directory", func(c *config.Config) { c.Monitor.ExcludeDirs = []string{filepath.Join(root, "skip")} }, []string{"a.php", "b.txt", "keep/d.php", "keep/e.log"}},
		{"excluded extension", func(c *config.Config) { c.Scanner.ScanIgnoreFilePatterns = []string{".log", "*.txt"} }, []string{"a.php", "keep/d.php", "skip/c.php"}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := walkAll(t, walkerFor(t, c.mutate), root); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestNewWalkerRejectsBadRegexes(t *testing.T) {
	for _, mutate := range []func(*config.Config){
		func(c *config.Config) { c.Scanner.IncludeRegex = "(" },
		func(c *config.Config) { c.Scanner.ExcludeRegex = "(" },
	} {
		cfg := &config.Config{}
		mutate(cfg)

		if _, err := NewWalker(cfg); err == nil {
			t.Errorf("a bad regex must fail NewWalker: %+v", cfg.Scanner)
		}
	}
}

func TestNewWalkerKeepsArchivePatternsOutOfTheIgnoreListWhenArchivesAreScanned(t *testing.T) {
	patterns := []string{"*.zip", "*.log", "*.tar.gz"}

	cfg := &config.Config{}
	cfg.Scanner.ScanIgnoreFilePatterns = patterns

	off, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	cfg.Scanner.Archive.Enabled = true
	cfg.Scanner.Archive.MaxDepth = 1
	cfg.Scanner.Archive.MaxEntries = 1
	cfg.Scanner.Archive.MaxEntrySize = "1M"
	cfg.Scanner.Archive.MaxTotalSize = "1M"
	cfg.Scanner.Archive.MaxRatio = 10
	cfg.Scanner.Archive.Timeout = "1s"
	cfg.Scanner.Archive.MaxArchiveSize = "1M"

	on, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if len(off.scanIgnore) != 3 || !reflect.DeepEqual(on.scanIgnore, []string{"*.log"}) {
		t.Errorf("archives off: %v, on: %v", off.scanIgnore, on.scanIgnore)
	}
}

func TestWalkSymlinks(t *testing.T) {
	base := t.TempDir()
	scope, outside := filepath.Join(base, "scope"), filepath.Join(base, "outside")
	writeTree(t, scope, "real.txt")
	writeTree(t, outside, "secret.txt")

	mustLink := func(target, link string) {
		t.Helper()

		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	mustLink(filepath.Join(scope, "real.txt"), filepath.Join(scope, "inner.lnk"))
	mustLink(filepath.Join(outside, "secret.txt"), filepath.Join(scope, "outer.lnk"))
	mustLink(filepath.Join(base, "nowhere"), filepath.Join(scope, "dangling.lnk"))
	mustLink(outside, filepath.Join(scope, "dir.lnk"))

	w := walkerFor(t, func(c *config.Config) { c.Scanner.MaxSymlinkDepth = 5 })

	var got []string
	err := w.Walk(context.Background(), scope, func(p string, _ os.FileInfo) error {
		got = append(got, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	sort.Strings(got)

	real, _ := filepath.EvalSymlinks(scope)
	want := []string{
		filepath.Join(outside, "secret.txt"), // outer.lnk, reported as its target
		filepath.Join(real, "real.txt"),
		filepath.Join(real, "real.txt"), // inner.lnk, reported as its target
	}

	resolvedOutside, _ := filepath.EvalSymlinks(outside)
	want[0] = filepath.Join(resolvedOutside, "secret.txt")
	sort.Strings(want)

	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v (a dangling link and a link to a directory give nothing, a directory link is not entered)", got, want)
	}
}

func TestWalkOfASymlinkRootAndAFileRoot(t *testing.T) {
	base := t.TempDir()
	writeTree(t, base, "d/a.txt", "f.txt")

	link := filepath.Join(base, "dlink")
	if err := os.Symlink(filepath.Join(base, "d"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	w := walkerFor(t, func(*config.Config) {})

	if got := walkAll(t, w, link); len(got) != 1 {
		t.Errorf("a symlinked root is followed: %v", got)
	}

	var seen []string
	err := w.Walk(context.Background(), filepath.Join(base, "f.txt"), func(p string, _ os.FileInfo) error {
		seen = append(seen, p)
		return nil
	})
	if err != nil || len(seen) != 1 {
		t.Errorf("a single-file root: %v %v", seen, err)
	}

	if err := w.Walk(context.Background(), filepath.Join(base, "gone"), func(string, os.FileInfo) error {
		t.Error("callback for a missing root")
		return nil
	}); err != nil {
		t.Errorf("a missing root is a warning: %v", err)
	}
}

func TestWalkPropagatesCancellationAndCallbackErrors(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "a", "b/c")

	w := walkerFor(t, func(*config.Config) {})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := w.Walk(ctx, root, func(string, os.FileInfo) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled walk: %v", err)
	}

	stop := errors.New("stop")
	if err := w.Walk(context.Background(), root, func(string, os.FileInfo) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("a callback error must end the walk: %v", err)
	}
}

func TestWalkSurvivesAnUnreadableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("directory permissions do not stop this user")
	}

	root := t.TempDir()
	writeTree(t, root, "open.txt", "locked/hidden.txt")

	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })

	if got := walkAll(t, walkerFor(t, func(*config.Config) {}), root); !reflect.DeepEqual(got, []string{"open.txt"}) {
		t.Errorf("got %v: an unreadable directory must be skipped, the rest still scanned", got)
	}
}
