//go:build windows

package main

import "os"

// Windows has no SIGHUP; a changed config file is picked up by the file watch (configwatch.go).
func signalHangup(c chan<- os.Signal) {}
