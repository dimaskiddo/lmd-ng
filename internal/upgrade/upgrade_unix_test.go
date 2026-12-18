//go:build !windows

package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceBinarySwapsAndKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "lmd-ng")
	next := filepath.Join(dir, "next")
	os.WriteFile(exe, []byte("old"), 0o755)
	os.WriteFile(next, []byte("new"), 0o644)

	if err := ReplaceBinary(exe, next, nil); err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(exe); string(got) != "new" {
		t.Fatalf("exe = %q, want new", got)
	}
	if got, _ := os.ReadFile(exe + ".old"); string(got) != "old" {
		t.Fatalf("backup = %q, want old", got)
	}
	if info, _ := os.Stat(exe); info.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v, want 0755", info.Mode().Perm())
	}
}

func TestReplaceBinaryRollsBackOnFailure(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "lmd-ng")
	os.WriteFile(exe, []byte("old"), 0o755)

	err := ReplaceBinary(exe, filepath.Join(dir, "missing"), nil)
	if err == nil {
		t.Fatal("expected error for missing new binary")
	}

	if got, readErr := os.ReadFile(exe); readErr != nil || string(got) != "old" {
		t.Fatalf("original binary not restored after failed swap: %q, %v", got, readErr)
	}
	if _, statErr := os.Stat(exe + ".old"); !os.IsNotExist(statErr) {
		t.Fatal("stale .old backup left behind after rollback")
	}
}
