//go:build windows

package service

import (
	"fmt"

	kservice "github.com/kardianos/service"
	"golang.org/x/sys/windows"
)

// applyPlatformConfig applies Windows-specific settings to the service Config.
func applyPlatformConfig(cfg *kservice.Config) {
	cfg.UserName = ""

	cfg.Option = kservice.KeyValue{
		"StartType":              "automatic",
		"OnFailure":              "restart",
		"OnFailureDelayDuration": "5s",
		"OnFailureResetPeriod":   60,
	}
}

// CheckPrivilege verifies the process token is elevated.
func CheckPrivilege() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("%w: re-run as Administrator or with UAC elevation", ErrInsufficientPrivilege)
	}

	return nil
}

// serviceDependencies lists the installed services the SCM must start first.
// the SCM has no weak dependency, so uninstalling DBS later leaves
// RTP with a dead one; reinstall RTP then.
func serviceDependencies(comp Component, remote bool) []string {
	var names []string
	for _, dep := range RequiredServices(comp, remote) {
		names = append(names, ServiceName(dep))
	}

	return names
}
