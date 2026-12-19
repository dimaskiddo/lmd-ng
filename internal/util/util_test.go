package util

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestIsUnlinked_NlinkZero(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Nlink check not applicable on Windows")
	}

	// Create file, unlink it while fd is still open → Nlink drops to 0
	dir := t.TempDir()
	target := filepath.Join(dir, "orphantest")
	if err := os.WriteFile(target, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// Remove directory entry — Nlink goes to 0 but inode survives via fd
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}

	// Stat the open fd to get inode info with Nlink=0
	info, err := os.Stat(f.Name()) // /proc/self/fd/N on Linux
	if err != nil {
		t.Skip("cannot stat fd path on this platform")
	}

	if !IsUnlinked(info) {
		t.Error("expected Nlink=0 file to be detected as unlinked")
	}
}

func TestIsUnlinked_RegularFileAndHashNameInTmpAreNot(t *testing.T) {
	dir := t.TempDir()

	// A "#" name used to be skipped under /tmp; malware can pick any name.
	for _, name := range []string{"legit.txt", "#hidden.php"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}

		if IsUnlinked(info) {
			t.Errorf("%s was taken for an unlinked file", name)
		}
	}
}

func TestIsPathExcludedHonoursARootExclusion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX root")
	}

	if !IsPathExcluded("/var/www/a.php", []string{"/"}) {
		t.Error("excluding / must exclude everything")
	}

	if IsPathExcluded("/var/wwwx/a.php", []string{"/var/www"}) {
		t.Error("/var/wwwx is not under /var/www")
	}
}
