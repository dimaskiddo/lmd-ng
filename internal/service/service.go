package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	kservice "github.com/kardianos/service"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// Component represents a daemon component that can be managed as a service.
type Component string

const (
	// ComponentATP is the removed Anti-Tamper Protection daemon. Kept only so
	// leftover lmd-ng-atp services can still be stopped and uninstalled.
	ComponentATP Component = "atp"

	// ComponentDBS is the Database Signature Service (server).
	ComponentDBS Component = "dbs"

	// ComponentRTP is the Real-Time Protector (client).
	ComponentRTP Component = "rtp"

	// legacyServiceName is the old monolithic service name used before the
	// client-server split. This is auto-uninstalled during migration.
	legacyServiceName = "lmd-ng"
)

// Dependencies maps each component to the set of services that must be running
// before it can start. RTP requires a live DBS server.
var Dependencies = map[Component][]Component{
	ComponentDBS: {},
	ComponentRTP: {ComponentDBS},
}

// DependenciesFor is Dependencies for this host: with a remote database server
// there is no local DBS service for RTP to wait for.
func DependenciesFor(comp Component, remote bool) []Component {
	if remote {
		return nil
	}

	return Dependencies[comp]
}

// RequiredServices is DependenciesFor limited to the services installed on this
// host, so an RTP service alone (its DBS run by hand, or not here) can start.
func RequiredServices(comp Component, remote bool) []Component {
	var deps []Component

	for _, dep := range DependenciesFor(comp, remote) {
		if IsServiceInstalled(dep) {
			deps = append(deps, dep)
		}
	}

	return deps
}

// ErrServiceNotInstalled is returned when the target service is not registered with the OS.
var ErrServiceNotInstalled = errors.New("service is not installed")

// ErrServiceAlreadyInstalled is returned when installing a service that is already registered.
var ErrServiceAlreadyInstalled = errors.New("service is already installed")

// ErrInsufficientPrivilege is returned when the caller does not have the
// required elevated privileges to install or uninstall a system service.
var ErrInsufficientPrivilege = errors.New("insufficient privileges: service management requires root (Linux/macOS) or Administrator (Windows) access")

// LMDService implements kservice.Interface. Actual daemon logic runs via the
// "lmd-ng daemon <component>" subcommand invoked through Arguments.
type LMDService struct{}

// Start is called by kardianos/service when the OS service manager starts the process.
func (s *LMDService) Start(svc kservice.Service) error {
	return nil
}

// Stop is called by kardianos/service when the OS service manager stops the process.
func (s *LMDService) Stop(svc kservice.Service) error {
	return nil
}

// ServiceName returns the OS service name for the given component.
func ServiceName(comp Component) string {
	return fmt.Sprintf("lmd-ng-%s", comp)
}

// displayName returns a human-readable display name for the given component.
func displayName(comp Component) string {
	switch comp {
	case ComponentDBS:
		return "LMD-NG Database Signature Service"

	case ComponentRTP:
		return "LMD-NG Real-Time Protector"

	default:
		return fmt.Sprintf("LMD-NG %s", comp)
	}
}

// buildServiceConfig constructs the kardianos/service Config, baking the
// component's --service, --config, and --log-file flags into Arguments.
func buildServiceConfig(exePath string, comp Component, cfgPath, logFilePath string, remote bool) *kservice.Config {
	// The service runs with the executable's directory as its working
	// directory, so a relative path typed by the operator would not resolve.
	args := []string{"daemon", string(comp), "--service"}
	if cfgPath != "" {
		args = append(args, "--config", absPath(cfgPath))
	}
	if logFilePath != "" {
		args = append(args, "--log-file", absPath(logFilePath))
	}

	cfg := &kservice.Config{
		Name:             ServiceName(comp),
		DisplayName:      displayName(comp),
		Description:      fmt.Sprintf("Linux Malware Detect Next Generation (LMD-NG) - %s", displayName(comp)),
		WorkingDirectory: filepath.Dir(exePath),
		Arguments:        args,
		Dependencies:     serviceDependencies(comp, remote),
	}

	applyPlatformConfig(cfg)

	return cfg
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}

	return p
}

// UninstallLegacyService removes the old monolithic "lmd-ng" service. Idempotent.
func UninstallLegacyService() error {
	if err := checkPrivilege(); err != nil {
		return fmt.Errorf("uninstall legacy service: %w", err)
	}

	svcConfig := &kservice.Config{Name: legacyServiceName}

	svc, err := kservice.New(&LMDService{}, svcConfig)
	if err != nil {
		return fmt.Errorf("failed to create legacy service handle: %w", err)
	}

	if !isInstalled(svc) {
		log.Debug("Legacy service not found, no migration needed", "service", legacyServiceName)
		return nil
	}

	log.Info("Migrating legacy monolithic service", "service", legacyServiceName)

	// Stop the legacy service (best-effort)
	if err := svc.Stop(); err != nil {
		log.Warn("Failed to stop legacy service during migration", "service", legacyServiceName, "error", err)
	}

	// Uninstall the legacy service
	if err := svc.Uninstall(); err != nil {
		return fmt.Errorf("failed to uninstall legacy service %s: %w", legacyServiceName, err)
	}

	log.Info("Legacy service uninstalled successfully", "service", legacyServiceName)
	return nil
}

// InstallService installs a specific component as an OS-level system service.
// exePath is the binary to register (the running executable when empty).
// cfgPath is the resolved config file path baked into the service arguments
// (empty to rely on auto-discovery). logFilePath is the component log path.
// remote means the database server is on another machine, so RTP waits for no local DBS.
// ponytail: RTP orders itself after a DBS service only when that service exists
// at install time; reinstall RTP after adding DBS to get the ordering.
func InstallService(exePath, cfgPath, logFilePath string, comp Component, remote bool) error {
	if err := checkPrivilege(); err != nil {
		return fmt.Errorf("install service %s: %w", comp, err)
	}

	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return fmt.Errorf("failed to resolve executable path: %w", err)
		}
	}

	svcConfig := buildServiceConfig(exePath, comp, cfgPath, logFilePath, remote)

	svc, err := kservice.New(&LMDService{}, svcConfig)
	if err != nil {
		return fmt.Errorf("failed to create service handle for %s: %w", comp, err)
	}

	if isInstalled(svc) {
		return fmt.Errorf("%w: %s", ErrServiceAlreadyInstalled, ServiceName(comp))
	}

	if err = svc.Install(); err != nil {
		return fmt.Errorf("failed to install service %s: %w", comp, err)
	}

	return nil
}

// UninstallService stops and removes a specific component's system service.
func UninstallService(comp Component) error {
	svc, err := existingService(comp)
	if err != nil {
		return err
	}

	if err := checkPrivilege(); err != nil {
		return fmt.Errorf("uninstall service %s: %w", comp, err)
	}

	// Stop is best-effort; a stopped service can still be uninstalled cleanly.
	if err := svc.Stop(); err != nil {
		log.Warn("Failed to stop service before uninstall", "service", comp, "error", err)
	}

	if err = svc.Uninstall(); err != nil {
		return fmt.Errorf("failed to uninstall service %s: %w", comp, err)
	}

	return nil
}

// StartService starts a specific component's system service.
func StartService(comp Component) error {
	svc, err := existingService(comp)
	if err != nil {
		return err
	}

	if err := checkPrivilege(); err != nil {
		return fmt.Errorf("start service %s: %w", comp, err)
	}

	if err = svc.Start(); err != nil {
		return fmt.Errorf("failed to start service %s: %w", comp, err)
	}

	return nil
}

// StopService stops a specific component's system service.
func StopService(comp Component) error {
	svc, err := existingService(comp)
	if err != nil {
		return err
	}

	if err := checkPrivilege(); err != nil {
		return fmt.Errorf("stop service %s: %w", comp, err)
	}

	if err = svc.Stop(); err != nil {
		return fmt.Errorf("failed to stop service %s: %w", comp, err)
	}

	return nil
}

// RestartService restarts a specific component's system service.
func RestartService(comp Component) error {
	svc, err := existingService(comp)
	if err != nil {
		return err
	}

	if err := checkPrivilege(); err != nil {
		return fmt.Errorf("restart service %s: %w", comp, err)
	}

	if err = svc.Restart(); err != nil {
		return fmt.Errorf("failed to restart service %s: %w", comp, err)
	}

	return nil
}

// isInstalled reports whether the OS service registry knows the service. Any
// Status error other than ErrNotInstalled (e.g. systemd "failed state") still
// means the service is registered.
func isInstalled(svc kservice.Service) bool {
	_, err := svc.Status()
	return !errors.Is(err, kservice.ErrNotInstalled)
}

// existingService returns a handle for a registered component service, or
// ErrServiceNotInstalled when the registry has no such service.
func existingService(comp Component) (kservice.Service, error) {
	svc, err := kservice.New(&LMDService{}, &kservice.Config{Name: ServiceName(comp)})
	if err != nil {
		return nil, fmt.Errorf("failed to create service handle for %s: %w", comp, err)
	}

	if !isInstalled(svc) {
		return nil, fmt.Errorf("%w: %s", ErrServiceNotInstalled, ServiceName(comp))
	}

	return svc, nil
}

// IsServiceInstalled checks whether an OS service with the given component
// name is currently installed. It does not require elevated privileges.
func IsServiceInstalled(comp Component) bool {
	_, err := existingService(comp)
	return err == nil
}

// StatusService reports the current OS service status for a component. It
// requires elevated privileges to query.
func StatusService(comp Component) (*kservice.Status, error) {
	if err := checkPrivilege(); err != nil {
		return nil, fmt.Errorf("status service %s: %w", comp, err)
	}

	svcConfig := &kservice.Config{Name: ServiceName(comp)}
	svc, err := kservice.New(&LMDService{}, svcConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create service handle for %s: %w", comp, err)
	}

	status, err := svc.Status()
	if err != nil {
		return nil, fmt.Errorf("failed to get status for %s: %w", comp, err)
	}

	return &status, nil
}
