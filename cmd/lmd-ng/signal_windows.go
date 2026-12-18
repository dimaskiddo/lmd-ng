//go:build windows

package main

import "os"

// Windows has no SIGHUP; configuration changes need a service restart.
func signalHangup(c chan<- os.Signal) {}
