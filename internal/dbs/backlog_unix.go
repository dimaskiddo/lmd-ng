//go:build !windows

package dbs

import "syscall"

func setBacklog(fd uintptr, backlog int) error {
	return syscall.Listen(int(fd), backlog)
}
