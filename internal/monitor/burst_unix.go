//go:build unix

package monitor

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// packageLocks are the files package managers lock while they work. dpkg, apt
// and rpm hold fcntl locks (some tools use flock); dnf keeps a pid file;
// pacman leaves db.lck behind while it runs.
var packageLocks = []string{
	"/var/lib/dpkg/lock-frontend",
	"/var/lib/dpkg/lock",
	"/var/lib/apt/lists/lock",
	"/var/cache/apt/archives/lock",
	"/var/lib/dnf/rpmdb_lock.pid",
	"/var/lib/rpm/.rpm.lock",
}

const pacmanLock = "/var/lib/pacman/db.lck"

// packageManagerBusy reports whether a package manager is working right now.
func packageManagerBusy() bool {
	if _, err := os.Stat(pacmanLock); err == nil {
		return true
	}

	for _, lock := range packageLocks {
		if lockHeld(lock) {
			return true
		}
	}

	return false
}

// lockHeld reports whether another process holds a lock on path. fcntl and
// flock locks do not see each other, so both are asked; nothing is left locked.
func lockHeld(path string) bool {
	if strings.HasSuffix(path, ".pid") {
		return pidFileAlive(path)
	}

	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	fd := int(f.Fd())

	probe := unix.Flock_t{Type: unix.F_WRLCK}
	if unix.FcntlFlock(uintptr(fd), unix.F_GETLK, &probe) == nil && probe.Type != unix.F_UNLCK {
		return true
	}

	err = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
	if err == nil {
		unix.Flock(fd, unix.LOCK_UN)
		return false
	}

	return errors.Is(err, unix.EWOULDBLOCK)
}

// pidFileAlive reports whether path names a process that still runs.
func pidFileAlive(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return false
	}

	err = unix.Kill(pid, 0)

	return err == nil || errors.Is(err, unix.EPERM)
}
