//go:build !windows

package util

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPinDirFollowsOwnedSymlinks(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "srv")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(base, "www")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	root, err := PinDir(link)
	if err != nil {
		t.Fatalf("link to a folder of the same owner: %v", err)
	}
	defer root.Close()

	if err := root.WriteFile("f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(real, "f")); err != nil {
		t.Fatalf("write did not land in the target: %v", err)
	}
}

func TestPinDirHoldsAfterSwap(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "d")
	other := filepath.Join(base, "other")

	for _, d := range []string{dir, other} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	root, err := PinDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(other, dir); err != nil {
		t.Fatal(err)
	}

	if err := root.WriteFile("f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(other, "f")); err == nil {
		t.Fatal("a swap after pinning redirected the write")
	}

	if _, err := os.Stat(filepath.Join(dir+".moved", "f")); err != nil {
		t.Fatalf("write did not stay in the pinned folder: %v", err)
	}
}

func TestOpenRegularInRefusesLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	root, err := PinDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	f, _, err := OpenRegularIn(root, "real")
	if err != nil {
		t.Fatalf("regular file: %v", err)
	}
	f.Close()

	if _, _, err := OpenRegularIn(root, "link"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("link: err = %v, want ErrUnsafePath", err)
	}
}

// A symlink owned by someone else cannot be tested without root, so the rule
// is checked through the helper on a file the test user does own.
func TestCheckLinkOwnerAllowsOwnTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}

	if err := checkLinkOwner(link, info); err != nil {
		t.Fatalf("own link to own file refused: %v", err)
	}
}

func TestResolveCheckedRefusesLinkToForeignFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a link owned by another user")
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "d")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}

	if err := os.Lchown(link, 12345, 12345); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveChecked(filepath.Join(link, "secret")); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("err = %v, want ErrUnsafePath", err)
	}

	if _, err := PinDir(link); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("PinDir err = %v, want ErrUnsafePath", err)
	}
}
