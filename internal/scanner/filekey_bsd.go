//go:build darwin || freebsd

package scanner

import (
	"os"
	"syscall"
)

// KeyOf builds the cache key of an open file's FileInfo. ok is false where the
// platform gives no stable identity.
func KeyOf(info os.FileInfo) (key FileKey, ok bool) {
	st, isStat := info.Sys().(*syscall.Stat_t)
	if !isStat {
		return FileKey{}, false
	}

	return FileKey{
		Dev: uint64(st.Dev), Ino: uint64(st.Ino), Size: st.Size,
		MtimeNs: st.Mtimespec.Nano(), CtimeNs: st.Ctimespec.Nano(),
	}, true
}
