package util

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegular(t *testing.T) {
	dir := t.TempDir()

	reg := filepath.Join(dir, "reg")
	if err := os.WriteFile(reg, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, info, err := OpenRegular(reg)
	if err != nil {
		t.Fatalf("regular file: %v", err)
	}
	f.Close()
	if info.Size() != 3 {
		t.Fatalf("size = %d, want 3", info.Size())
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	f, _, err = OpenRegular(link)
	if err != nil {
		t.Fatalf("symlink to regular file: %v", err)
	}
	f.Close()

	if _, _, err = OpenRegular(dir); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("directory: err = %v, want ErrNotRegular", err)
	}

	if _, _, err = OpenRegular(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: err = %v, want ErrNotExist", err)
	}
}

func TestOpenScanTarget(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "reg")
	if err := os.WriteFile(reg, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "gone"), dangling); err != nil {
		t.Fatal(err)
	}

	f, _, resolved, err := OpenScanTarget(link, 5)
	if err != nil {
		t.Fatalf("symlink: %v", err)
	}
	f.Close()
	if resolved != reg {
		t.Fatalf("resolved = %q, want %q", resolved, reg)
	}

	for name, p := range map[string]string{"dangling": dangling, "dir": dir, "missing": filepath.Join(dir, "x")} {
		if _, _, _, err := OpenScanTarget(p, 5); !IsSkippable(err) {
			t.Errorf("%s: err = %v, want skippable", name, err)
		}
	}
}
