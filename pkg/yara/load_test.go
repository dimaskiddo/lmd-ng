package yara

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeRules(t *testing.T, path, body string) string {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestYARALoadFileErrors(t *testing.T) {
	root := t.TempDir()

	for name, path := range map[string]string{
		"missing":          filepath.Join(root, "absent.yar"),
		"directory":        root,
		"missing in a dir": filepath.Join(root, "no", "such", "file.yar"),
	} {
		if err := New().LoadFile(path, root); err == nil {
			t.Errorf("%s: LoadFile returned no error", name)
		}
	}

	big := writeRules(t, filepath.Join(root, "big.yar"), "")
	if err := os.Truncate(big, maxYARASource+1); err != nil {
		t.Fatal(err)
	}

	if err := New().LoadFile(big, root); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized rules file: err = %v", err)
	}
}

func TestYARALoadFileWithARootThatDoesNotExistStillLoads(t *testing.T) {
	dir := t.TempDir()
	path := writeRules(t, filepath.Join(dir, "a.yar"), `rule main { strings: $a = "main" condition: $a }`)

	s := New()
	if err := s.LoadFile(path, filepath.Join(dir, "missing-root")); err != nil {
		t.Fatal(err)
	}

	if got := match(s, "main"); !slices.Equal(got, []string{"main"}) {
		t.Errorf("got %v", got)
	}
}

func TestYARALoadFollowsSymlinkedRules(t *testing.T) {
	dir := t.TempDir()
	real := writeRules(t, filepath.Join(dir, "real.yar"), `rule main { strings: $a = "main" condition: $a }`)

	link := filepath.Join(dir, "link.yar")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks are not available:", err)
	}

	s := New()
	if err := s.LoadFile(link, dir); err != nil {
		t.Fatal(err)
	}

	if s.TotalCount() != 1 {
		t.Errorf("TotalCount = %d, want 1", s.TotalCount())
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk gone") }

func TestYARALoadReaderErrors(t *testing.T) {
	err := New().Load(failingReader{}, "src")
	if err == nil || !strings.Contains(err.Error(), "disk gone") {
		t.Errorf("a failing reader: err = %v", err)
	}

	err = New().Load(bytes.NewReader(make([]byte, maxYARASource+1)), "huge")
	if err == nil || !strings.Contains(err.Error(), "huge") {
		t.Errorf("a source over the limit: err = %v", err)
	}
}

func TestYARAIncludeRefusals(t *testing.T) {
	root := t.TempDir()

	writeRules(t, filepath.Join(root, "ok.yar"), `rule fine { strings: $a = "fine" condition: $a }`)

	// A chain longer than maxIncludeDepth: chain0 includes chain1, and so on.
	for i := 0; i <= maxIncludeDepth+2; i++ {
		writeRules(t, filepath.Join(root, fmt.Sprintf("chain%d.yar", i)),
			fmt.Sprintf("include \"chain%d.yar\"\nrule c%d { strings: $a = \"c%d\" condition: $a }", i+1, i, i))
	}

	for name, tc := range map[string]struct {
		main    string
		skipped int
	}{
		"not a path":       {"include 5\nrule m { strings: $a = \"m\" condition: $a }", 1},
		"bad escape":       {"include \"\\q.yar\"\nrule m { strings: $a = \"m\" condition: $a }", 1},
		"dangling escape":  {"include \"x\\\"\nrule m { strings: $a = \"m\" condition: $a }", 1},
		"absolute inside":  {fmt.Sprintf("include %q\nrule m { strings: $a = \"m\" condition: $a }", filepath.Join(root, "ok.yar")), 0},
		"too deep a chain": {"include \"chain0.yar\"\nrule m { strings: $a = \"m\" condition: $a }", 1},
	} {
		main := writeRules(t, filepath.Join(root, "main.yar"), tc.main)

		s := New()
		if err := s.LoadFile(main, root); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if s.Skipped["include"] != tc.skipped {
			t.Errorf("%s: Skipped[include] = %d, want %d (%v)", name, s.Skipped["include"], tc.skipped, s.Skipped)
		}

		if len(match(s, "m")) != 1 {
			t.Errorf("%s: the including file's own rule must still load", name)
		}
	}
}

func TestYARAIncludeOfAnOversizedFileIsSkipped(t *testing.T) {
	root := t.TempDir()

	huge := writeRules(t, filepath.Join(root, "huge.yar"), "")
	if err := os.Truncate(huge, maxYARASource+1); err != nil {
		t.Fatal(err)
	}

	main := writeRules(t, filepath.Join(root, "main.yar"), "include \"huge.yar\"\nrule m { strings: $a = \"m\" condition: $a }")

	s := New()
	if err := s.LoadFile(main, root); err != nil {
		t.Fatal(err)
	}

	if s.Skipped["include"] != 1 || len(match(s, "m")) != 1 {
		t.Errorf("skipped %v", s.Skipped)
	}
}

func TestYARAIncludeBudgetEndsALoopOfIncludes(t *testing.T) {
	root := t.TempDir()

	// Many includes of one small file: each costs at least minIncludeCost, so the
	// budget runs out before the list does.
	writeRules(t, filepath.Join(root, "small.yar"), "")

	var sb strings.Builder

	count := maxIncludeBytes/minIncludeCost + 10
	for i := 0; i < count; i++ {
		sb.WriteString("include \"small.yar\"\n")
	}

	sb.WriteString("rule m { strings: $a = \"m\" condition: $a }")

	main := writeRules(t, filepath.Join(root, "main.yar"), sb.String())

	s := New()
	if err := s.LoadFile(main, root); err != nil {
		t.Fatal(err)
	}

	if s.Skipped["include"] < 10 {
		t.Errorf("Skipped[include] = %d, want the includes past the budget refused", s.Skipped["include"])
	}

	if len(match(s, "m")) != 1 {
		t.Error("the main rule must survive the refused includes")
	}
}

func TestYARASkipErrorMessage(t *testing.T) {
	if got := (yskipErr{"module"}).Error(); got != "unsupported: module" {
		t.Errorf("Error() = %q", got)
	}
}
