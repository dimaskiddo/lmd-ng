package allowlist

import "os"

func untrusted(os.FileInfo) bool { return false }
