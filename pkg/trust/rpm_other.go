//go:build !linux

package trust

// rpm databases are only read on Linux, which keeps the SQLite driver out of other builds.
func (x *Index) readRPM(map[string]record) {}
