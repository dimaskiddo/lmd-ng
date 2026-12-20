//go:build windows

package main

import "os"

// Windows has no SIGHUP; a changed config file is picked up by the file watch (config_watch.go).
func signalHangup(c chan<- os.Signal) {}
