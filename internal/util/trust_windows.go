package util

import "os"

// Untrusted reports whether a root process should refuse the file. Windows
// relies on the folder's ACL instead.
func Untrusted(os.FileInfo) bool { return false }
