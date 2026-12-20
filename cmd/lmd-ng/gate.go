package main

import (
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

const (
	secAccess = "Access"

	// nothingChanged is the headline of a command that was refused or failed
	// before it changed anything.
	nothingChanged = "Nothing was changed"
)

var errNeedAdmin = hint("This command needs administrator rights.",
	"Run it with sudo (Linux/macOS), or from an Administrator prompt (Windows)")

// adminGate guards a command that weakens or changes protection. It needs
// administrator rights and, once a configuration password is set, that
// password, typed at a terminal.
var adminGate = func() error { return checkGate(service.CheckPrivilege, askPassword) }

func checkGate(privileged func() error, ask func(prompt, passFile string) error) error {
	if privileged() != nil {
		return errNeedAdmin
	}

	// Without a config file no password can have been set.
	_, passFile, err := configPaths()
	if err != nil || !config.PasswordSet(passFile) {
		return nil
	}

	return ask("Configuration password: ", passFile)
}

// gate runs adminGate before a command starts. A refusal is shown as a report
// and returned, so the command stops.
func gate(title string, out *outputFlags) error {
	err := adminGate()
	if err == nil {
		return nil
	}

	shown := runReport(title, out, func(r *status.Report, _ *status.Spinner) {
		failErr(r, secAccess, "Permission", "refused", err)
		r.Finish(nothingChanged)
	})
	if shown != nil {
		return shown
	}

	return errReported
}
