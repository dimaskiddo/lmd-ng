//go:build unix

package dbs

import (
	"crypto/tls"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestSocketGroupOpensTheSocketToThatGroup(t *testing.T) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("no name for the group of this process: %v", err)
	}

	path := filepath.Join(t.TempDir(), "s.sock")

	ln, err := newUnixListener(path, g.Name, 128, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	if got := info.Mode().Perm(); got != 0o660 {
		t.Errorf("socket mode = %o, want 660", got)
	}

	if gid := info.Sys().(*syscall.Stat_t).Gid; int(gid) != os.Getgid() {
		t.Errorf("socket group = %d, want %d", gid, os.Getgid())
	}
}

func TestSocketWithoutAGroupStaysPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")

	ln, err := newUnixListener(path, "", 128, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v, want 600", info.Mode().Perm(), err)
	}
}

func TestUnknownSocketGroupIsAStartError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")

	if ln, err := newUnixListener(path, "no-such-group-lmd-ng", 128, &tls.Config{}); err == nil {
		ln.Close()
		t.Fatal("expected an error for an unknown group")
	}

	if _, err := os.Lstat(path); err == nil {
		t.Error("a socket was left behind")
	}
}
