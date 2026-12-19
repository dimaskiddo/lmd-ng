//go:build !unix

package monitor

// packageManagerBusy reports whether a package manager is working. There is no
// reliable way to tell on this platform.
func packageManagerBusy() bool { return false }
