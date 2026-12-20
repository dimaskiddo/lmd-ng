package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyFileKeepsContentAndMode(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")

	if err := os.WriteFile(src, []byte("binary bytes"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := copyFile(src, dst); err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(dst); string(got) != "binary bytes" {
		t.Fatalf("dst = %q", got)
	}

	if info, _ := os.Stat(dst); info.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
}

func TestCopyFileTruncatesAnExistingTarget(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")

	os.WriteFile(src, []byte("new"), 0o644)
	os.WriteFile(dst, []byte("a much longer old content"), 0o644)

	if err := copyFile(src, dst); err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(dst); string(got) != "new" {
		t.Fatalf("dst = %q, want new", got)
	}
}

func TestCopyFileErrors(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.WriteFile(src, []byte("x"), 0o644)

	if err := copyFile(filepath.Join(dir, "missing"), filepath.Join(dir, "dst")); err == nil {
		t.Error("missing source: expected an error")
	}

	if err := copyFile(src, filepath.Join(dir, "no-such-dir", "dst")); err == nil {
		t.Error("missing target folder: expected an error")
	}

	if err := copyFile(src, dir); err == nil {
		t.Error("target is a folder: expected an error")
	}
}
