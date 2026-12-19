package quarantine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stripEvil removes every line holding "EVIL", like a sed rule would.
func stripEvil(src io.Reader, dst io.Writer) (bool, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return false, err
	}

	var out []string

	changed := false

	for _, line := range strings.SplitAfter(string(data), "\n") {
		if strings.Contains(line, "EVIL") {
			changed = true
			continue
		}

		out = append(out, line)
	}

	_, err = io.WriteString(dst, strings.Join(out, ""))

	return changed, err
}

func passVerify(context.Context, string) error { return nil }

func TestCleanReplacesTheFileAndKeepsTheOriginalAsBackup(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		e := newEnv(t, encrypt)
		orig := e.write(t, "page.php", "<?php\nEVIL();\necho 1;\n")

		if err := os.Chmod(orig, 0o640); err != nil {
			t.Fatal(err)
		}

		before, _ := os.Stat(orig)
		old := time.Now().Add(-48 * time.Hour)
		os.Chtimes(orig, old, old)

		backup, err := e.qm.Clean(context.Background(), orig, "Sig.Test.1", "HEX", stripEvil, passVerify)
		if err != nil {
			t.Fatalf("encrypt=%v: %v", encrypt, err)
		}

		got, _ := os.ReadFile(orig)
		if string(got) != "<?php\necho 1;\n" {
			t.Fatalf("encrypt=%v: cleaned file = %q", encrypt, got)
		}

		after, _ := os.Stat(orig)
		if after.Mode() != before.Mode() {
			t.Errorf("mode changed: %v -> %v", before.Mode(), after.Mode())
		}

		if time.Since(after.ModTime()) > time.Minute {
			t.Errorf("a cleaned file keeps no old mtime: %v", after.ModTime())
		}

		list, err := e.qm.List(context.Background())
		if err != nil || len(list) != 1 || !list[0].Cleaned || list[0].OriginalPath != orig {
			t.Fatalf("list = %+v, %v", list, err)
		}

		// The backup holds the infected original, byte for byte.
		exported := filepath.Join(t.TempDir(), "evidence")
		if _, err := e.qm.ExportTo(context.Background(), backup, exported, false); err != nil {
			t.Fatal(err)
		}

		if b, _ := os.ReadFile(exported); string(b) != "<?php\nEVIL();\necho 1;\n" {
			t.Fatalf("encrypt=%v: backup = %q", encrypt, b)
		}

		// Restoring would put the infection back over the cleaned file, so it needs force.
		if _, err := e.qm.Restore(context.Background(), backup, false); !errors.Is(err, ErrTargetExists) {
			t.Fatalf("restore without force: %v", err)
		}

		if entries, _ := os.ReadDir(e.qDir); len(entries) != 2 {
			t.Fatalf("quarantine folder holds %d files, want the backup and its metadata", len(entries))
		}

		if leftovers, _ := filepath.Glob(filepath.Join(e.workDir, ".lmd-*")); len(leftovers) != 0 {
			t.Fatalf("temp files left beside the file: %v", leftovers)
		}
	}
}

func TestCleanChangesNothingWhenItCannotClean(t *testing.T) {
	const infected = "<?php\nEVIL();\n"

	cases := map[string]struct {
		rewrite RewriteFunc
		verify  VerifyFunc
	}{
		"nothing to remove": {func(src io.Reader, dst io.Writer) (bool, error) { io.Copy(dst, src); return false, nil }, passVerify},
		"nothing left":      {func(io.Reader, io.Writer) (bool, error) { return true, nil }, passVerify},
		"rewrite fails":     {func(io.Reader, io.Writer) (bool, error) { return false, errors.New("boom") }, passVerify},
		"still matches":     {stripEvil, func(context.Context, string) error { return errors.New("still detected") }},
	}

	for name, c := range cases {
		e := newEnv(t, true)
		orig := e.write(t, "page.php", infected)

		_, err := e.qm.Clean(context.Background(), orig, "Sig", "HEX", c.rewrite, c.verify)
		if !errors.Is(err, ErrNotCleaned) {
			t.Errorf("%s: err = %v", name, err)
		}

		if got, _ := os.ReadFile(orig); string(got) != infected {
			t.Errorf("%s: the original was modified: %q", name, got)
		}

		if entries, _ := os.ReadDir(e.qDir); len(entries) != 0 {
			t.Errorf("%s: left %d files in quarantine", name, len(entries))
		}
	}
}

func TestCleanVerifiesTheCopyThatWillBeInstalled(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "page.php", "a\nEVIL\nb\n")

	var seen string

	_, err := e.qm.Clean(context.Background(), orig, "Sig", "HEX", stripEvil, func(_ context.Context, path string) error {
		if !strings.HasPrefix(path, e.qDir+string(filepath.Separator)) {
			t.Errorf("the copy is checked at %s, outside the private quarantine folder", path)
		}

		if filepath.Ext(path) != ".php" {
			t.Errorf("the copy is checked as %s, the language is told by the extension", filepath.Base(path))
		}

		b, _ := os.ReadFile(path)
		seen = string(b)

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(orig); string(got) != seen {
		t.Fatalf("installed %q but verified %q", got, seen)
	}

	if left, _ := filepath.Glob(filepath.Join(e.qDir, "q-*")); len(left) != 0 {
		t.Fatalf("staging files left: %v", left)
	}
}

func TestCleanRefusesAFileThatChangedMeanwhile(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "page.php", "a\nEVIL\nb\n")

	_, err := e.qm.Clean(context.Background(), orig, "Sig", "HEX", stripEvil, func(context.Context, string) error {
		// A writer appends while the copy is being checked.
		f, err := os.OpenFile(orig, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()

		f.WriteString("EVIL2\n")

		return nil
	})
	if !errors.Is(err, errChanged) {
		t.Fatalf("err = %v", err)
	}

	if got, _ := os.ReadFile(orig); !bytes.Contains(got, []byte("EVIL2")) {
		t.Fatalf("the newer content was overwritten: %q", got)
	}

	if entries, _ := os.ReadDir(e.qDir); len(entries) != 0 {
		t.Fatalf("the backup was not rolled back: %d files", len(entries))
	}

	if leftovers, _ := filepath.Glob(filepath.Join(e.workDir, ".lmd-*")); len(leftovers) != 0 {
		t.Fatalf("temp files left: %v", leftovers)
	}
}

func TestCleanRefusesAFileSwappedForAnotherOne(t *testing.T) {
	e := newEnv(t, false)
	orig := e.write(t, "page.php", "a\nEVIL\nb\n")

	_, err := e.qm.Clean(context.Background(), orig, "Sig", "HEX", stripEvil, func(context.Context, string) error {
		// The original is replaced by a different file under the same name.
		os.Remove(orig)

		return os.WriteFile(orig, []byte("someone else's file\n"), 0o644)
	})
	if !errors.Is(err, errChanged) {
		t.Fatalf("err = %v", err)
	}

	if got, _ := os.ReadFile(orig); string(got) != "someone else's file\n" {
		t.Fatalf("a file that was not the one scanned was replaced: %q", got)
	}
}

func TestCleanNeverFollowsAFolderSwappedForASymlink(t *testing.T) {
	e := newEnv(t, false)

	dir := filepath.Join(e.workDir, "site")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	victimDir := filepath.Join(e.workDir, "elsewhere")
	if err := os.Mkdir(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(victimDir, "page.php")
	if err := os.WriteFile(victim, []byte("a\nEVIL\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	orig := filepath.Join(dir, "page.php")
	if err := os.WriteFile(orig, []byte("a\nEVIL\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// The folder is swapped for a symlink after the file was opened through it.
	_, err := e.qm.Clean(context.Background(), orig, "Sig", "HEX", stripEvil, func(context.Context, string) error {
		if err := os.Rename(dir, dir+".moved"); err != nil {
			t.Fatal(err)
		}

		return os.Symlink(victimDir, dir)
	})
	if err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(victim); string(got) != "a\nEVIL\nb\n" {
		t.Fatalf("a file outside the original folder was changed: %q", got)
	}

	// The pinned folder is the one that held the file, wherever it is named now.
	if got, _ := os.ReadFile(filepath.Join(dir+".moved", "page.php")); string(got) != "a\nb\n" {
		t.Fatalf("the file in its original folder = %q", got)
	}
}

func TestCleanStopsWhenCancelled(t *testing.T) {
	e := newEnv(t, true)
	orig := e.write(t, "page.php", "a\nEVIL\n")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := e.qm.Clean(ctx, orig, "Sig", "HEX", stripEvil, passVerify); err == nil {
		t.Fatal("a cancelled clean must fail")
	}

	if got, _ := os.ReadFile(orig); string(got) != "a\nEVIL\n" {
		t.Fatalf("original modified: %q", got)
	}
}

func TestStagingNamesAreSweptButEntriesAreNot(t *testing.T) {
	for name, want := range map[string]bool{
		"q-123.tmp": true, "q-123.tmp.php": true, ".lmd-restore-ab.tmp": true,
		"q-x.tmp.0123abcd.quarantined": false, "q-x.tmp.0123abcd.quarantined.json": false,
		"page.php.0123abcd.quarantined": false, "other.tmp": false,
	} {
		if isStagingName(name) != want {
			t.Errorf("isStagingName(%q) = %v", name, !want)
		}
	}
}
