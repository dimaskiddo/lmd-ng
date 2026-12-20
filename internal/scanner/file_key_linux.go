//go:build linux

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
		Dev: uint64(st.Dev), Ino: st.Ino, Size: st.Size,
		MtimeNs: st.Mtim.Nano(), CtimeNs: st.Ctim.Nano(),
	}, true
}
