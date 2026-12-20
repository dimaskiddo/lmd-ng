//go:build !windows

package scanner

import (
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestWalkSkipsSpecialFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "regular.txt")

	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Skipf("fifo unavailable: %v", err)
	}

	if got := walkAll(t, walkerFor(t, func(*config.Config) {}), root); !reflect.DeepEqual(got, []string{"regular.txt"}) {
		t.Errorf("got %v, want only the regular file", got)
	}
}

func TestParseID(t *testing.T) {
	cases := []struct {
		in   string
		want uint32
		ok   bool
	}{
		{"0", 0, true},
		{"1000", 1000, true},
		{"4294967295", 4294967295, true},
		{"4294967296", 0, false}, // overflows uint32
		{"-1", 0, false},
		{"alice", 0, false},
		{"", 0, false},
	}

	for _, c := range cases {
		if got, ok := parseID(c.in); ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseID(%q) = %d, %v; want %d, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func currentOwner(t *testing.T) (*user.User, *user.Group) {
	t.Helper()

	u, err := user.Current()
	if err != nil {
		t.Skipf("no current user: %v", err)
	}

	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Skipf("no primary group: %v", err)
	}

	return u, g
}

func TestOwnerFilterSkipsByUserAndGroupName(t *testing.T) {
	u, g := currentOwner(t)
	root := t.TempDir()
	writeTree(t, root, "mine.txt")

	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   []string
	}{
		{"nothing ignored", func(*config.Config) {}, []string{"mine.txt"}},
		{"own user ignored", func(c *config.Config) { c.Scanner.IgnoreUsers = []string{u.Username} }, nil},
		{"own group ignored", func(c *config.Config) { c.Scanner.IgnoreGroups = []string{g.Name} }, nil},
		{"unknown names are ignored with a warning", func(c *config.Config) {
			c.Scanner.IgnoreUsers = []string{"no-such-user-lmdng"}
			c.Scanner.IgnoreGroups = []string{"no-such-group-lmdng"}
		}, []string{"mine.txt"}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := walkAll(t, walkerFor(t, c.mutate), root)
			if len(got) != len(c.want) || (len(got) > 0 && !reflect.DeepEqual(got, c.want)) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestOwnerFilterNumericIDsAndRoot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "f")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	stat := info.Sys().(*syscall.Stat_t)
	uid, gid := strconv.Itoa(int(stat.Uid)), strconv.Itoa(int(stat.Gid))

	t.Run("a bare number is the owner's uid or gid", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Scanner.IgnoreUsers = []string{uid}

		if !newOwnerFilter(cfg).skip(path, info) {
			t.Errorf("ignore_users %q did not skip a file owned by uid %s", uid, uid)
		}

		cfg = &config.Config{}
		cfg.Scanner.IgnoreGroups = []string{gid}

		if !newOwnerFilter(cfg).skip(path, info) {
			t.Errorf("ignore_groups %q did not skip a file owned by gid %s", gid, gid)
		}
	})

	t.Run("a number that is not the owner's, or no number at all, skips nothing", func(t *testing.T) {
		for _, entry := range []string{"4000000", "-1", "abc"} {
			cfg := &config.Config{}
			cfg.Scanner.IgnoreUsers = []string{entry}
			cfg.Scanner.IgnoreGroups = []string{entry}

			if newOwnerFilter(cfg).skip(path, info) {
				t.Errorf("entry %q skipped a file it does not own", entry)
			}
		}
	})

	t.Run("the owner's ids match what the names resolve to", func(t *testing.T) {
		u, g := currentOwner(t)
		if u.Uid != uid || g.Gid != gid {
			t.Skipf("the file is owned by %s:%s, not the current account", uid, gid)
		}

		cfg := &config.Config{}
		cfg.Scanner.IgnoreUsers = []string{u.Username}

		f := newOwnerFilter(cfg)
		if !f.skip(path, info) || f.uids[stat.Uid] != u.Username {
			t.Errorf("uids = %v", f.uids)
		}
	})

	t.Run("ignore_root follows the owner", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Scanner.IgnoreRoot = true

		if got, want := newOwnerFilter(cfg).skip(path, info), stat.Uid == 0; got != want {
			t.Errorf("skip = %v for uid %d", got, stat.Uid)
		}
	})

	t.Run("an entry without unix ownership is never skipped", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Scanner.IgnoreRoot = true
		cfg.Scanner.IgnoreUsers = []string{uid}

		if newOwnerFilter(cfg).skip(path, bareInfo{info}) {
			t.Error("a FileInfo with no Stat_t must pass")
		}
	})

	t.Run("an empty filter skips nothing", func(t *testing.T) {
		if newOwnerFilter(&config.Config{}).skip(path, info) {
			t.Error("skipped")
		}
	})

}

type bareInfo struct{ os.FileInfo }

func (bareInfo) Sys() any { return nil }
