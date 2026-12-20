//go:build !windows

package dbs

func isPlatformDisconnect(error) bool { return false }
