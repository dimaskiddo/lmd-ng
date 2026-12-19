//go:build !linux && !darwin && !freebsd

package scanner

import "os"

// KeyOf builds the cache key of an open file's FileInfo. ok is false where the
// platform gives no stable identity, so nothing is cached.
func KeyOf(os.FileInfo) (key FileKey, ok bool) { return FileKey{}, false }
