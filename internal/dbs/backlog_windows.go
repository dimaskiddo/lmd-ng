//go:build windows

package dbs

// setBacklog is a no-op: socket_backlog has no effect on Windows, where the
// backlog Go chose at listen time stays in place.
func setBacklog(fd uintptr, backlog int) error {
	return nil
}
