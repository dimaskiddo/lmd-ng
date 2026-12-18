//go:build !windows

package util

import "syscall"

// O_NONBLOCK keeps open(2) on a FIFO, and reads on special files such as
// /proc/kmsg, from blocking a root scanner forever.
const openFlags = syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC
