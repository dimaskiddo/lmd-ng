//go:build !windows

package scanner

import (
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// ownerFilter skips files by owner per ignore_root / ignore_users /
// ignore_groups. User and group names are resolved to IDs once, because an NSS
// lookup per scanned file is slow.
type ownerFilter struct {
	ignoreRoot bool
	uids, gids map[uint32]string
}

func newOwnerFilter(cfg *config.Config) ownerFilter {
	f := ownerFilter{
		ignoreRoot: cfg.Scanner.IgnoreRoot,
		uids:       map[uint32]string{},
		gids:       map[uint32]string{},
	}

	for _, name := range cfg.Scanner.IgnoreUsers {
		u, err := user.Lookup(name)
		if err != nil {
			// Like find -user: a name that is no account is taken as a numeric ID, which may have no account.
			if id, ok := parseID(name); ok {
				f.uids[id] = name
				continue
			}

			log.Warn("ignore_users entry does not resolve to a user", "user", name, "error", err)

			continue
		}

		if id, ok := parseID(u.Uid); ok {
			f.uids[id] = name
		}
	}

	for _, name := range cfg.Scanner.IgnoreGroups {
		g, err := user.LookupGroup(name)
		if err != nil {
			if id, ok := parseID(name); ok {
				f.gids[id] = name
				continue
			}

			log.Warn("ignore_groups entry does not resolve to a group", "group", name, "error", err)

			continue
		}

		if id, ok := parseID(g.Gid); ok {
			f.gids[id] = name
		}
	}

	return f
}

// skip reports whether the file's owner is excluded from scanning.
func (f ownerFilter) skip(path string, info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}

	if f.ignoreRoot && stat.Uid == 0 {
		log.Debug("Skipping file owned by root", "path", path)
		return true
	}

	if name, ok := f.uids[stat.Uid]; ok {
		log.Debug("Skipping file due to ignore_users", "path", path, "user", name)
		return true
	}

	if name, ok := f.gids[stat.Gid]; ok {
		log.Debug("Skipping file due to ignore_groups", "path", path, "group", name)
		return true
	}

	return false
}

func parseID(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil
}
