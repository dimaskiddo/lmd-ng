package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/service"
)

func serviceCmd() *cobra.Command {
	serviceCmd := &cobra.Command{
		Use:   "service",
		Short: "LMD-NG Service Management",
		Long: `Manage LMD-NG Service Installation / Uninstallation.

Service install and uninstall operations require elevated privileges:
  - Linux / macOS : run with sudo or as root
  - Windows       : run from an Administrator command prompt

Components:
  dbs   Database Signature Service (server)
  rtp   Real-Time Protector (client)
  atp   Removed Anti-Tamper Protection; accepted by stop/uninstall only, to
        clean up a leftover service

If no component is specified, the command acts on all installed components.
For install/start/restart: DBS, then RTP.
For stop/uninstall: RTP, then DBS, then a leftover ATP service if present.

A component that is not installed (or, for install, already installed) is
reported and skipped.`,
	}

	activeArgs := cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs)
	activeComponents := []string{string(service.ComponentDBS), string(service.ComponentRTP)}
	removeComponents := append([]string{string(service.ComponentATP)}, activeComponents...)

	installCmd := &cobra.Command{
		Use:       "install [dbs|rtp]",
		Short:     "Install LMD-NG as System Service",
		Args:      activeArgs,
		ValidArgs: activeComponents,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()
			components := resolveComponents(args, false) // install order: dbs first

			// Resolve the config file path to bake into the service arguments,
			// so each service starts with the same explicit config.
			cfgPath := cfgMgr.Viper.ConfigFileUsed()

			// Optional override: a single log file for the installed component(s).
			logFile, _ := cmd.Flags().GetString("log-file")

			// Auto-migrate: uninstall legacy monolithic service if it exists
			if err := service.UninstallLegacyService(); err != nil {
				// Non-fatal — legacy service may not exist
				log.Debug("Legacy service migration check", "result", err)
			}

			for _, comp := range components {
				compLogFile := logFile
				if compLogFile == "" {
					compLogFile = defaultLogFile(cfg, string(comp))
				}

				if err := service.InstallService("", cfgPath, compLogFile, comp); err != nil {
					handleServiceError(err, "install", comp)
					return
				}

				log.Info("Service installed successfully", "component", comp, "log_file", compLogFile)
			}
		},
	}
	installCmd.Flags().String("log-file", "", "Override the default log file path baked into the installed service(s)")
	serviceCmd.AddCommand(installCmd)

	serviceCmd.AddCommand(&cobra.Command{
		Use:       "uninstall [atp|dbs|rtp]",
		Short:     "Stop and Remove the LMD-NG from System Service",
		Args:      activeArgs,
		ValidArgs: removeComponents,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()
			components := resolveComponents(args, true) // uninstall order: rtp first

			// Auto-migrate: uninstall legacy monolithic service if it exists
			if err := service.UninstallLegacyService(); err != nil {
				// Non-fatal — legacy service may not exist
				log.Debug("Legacy service migration check", "result", err)
			}

			for _, comp := range components {
				if err := service.UninstallService(cfg, comp); err != nil {
					if skipService(err, comp) {
						continue
					}
					handleServiceError(err, "uninstall", comp)
					return
				}

				log.Info("Service uninstalled successfully", "component", comp)
			}
		},
	})

	serviceCmd.AddCommand(&cobra.Command{
		Use:       "start [dbs|rtp]",
		Short:     "Start LMD-NG System Service",
		Args:      activeArgs,
		ValidArgs: activeComponents,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()
			components := resolveComponents(args, false) // start order: dbs first

			for _, comp := range components {
				if err := service.StartService(cfg, comp); err != nil {
					if skipService(err, comp) {
						continue
					}
					handleServiceError(err, "start", comp)
					return
				}

				log.Info("Service started successfully", "component", comp)
			}
		},
	})

	serviceCmd.AddCommand(&cobra.Command{
		Use:       "stop [atp|dbs|rtp]",
		Short:     "Stop LMD-NG System Service",
		Args:      activeArgs,
		ValidArgs: removeComponents,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()
			components := resolveComponents(args, true) // stop order: rtp first

			for _, comp := range components {
				if err := service.StopService(cfg, comp); err != nil {
					if skipService(err, comp) {
						continue
					}
					handleServiceError(err, "stop", comp)
					return
				}

				log.Info("Service stopped successfully", "component", comp)
			}
		},
	})

	serviceCmd.AddCommand(&cobra.Command{
		Use:       "restart [dbs|rtp]",
		Short:     "Restart LMD-NG System Service",
		Args:      activeArgs,
		ValidArgs: activeComponents,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()
			components := resolveComponents(args, false) // restart order: dbs first

			for _, comp := range components {
				if err := service.RestartService(cfg, comp); err != nil {
					if skipService(err, comp) {
						continue
					}
					handleServiceError(err, "restart", comp)
					return
				}

				log.Info("Service restarted successfully", "component", comp)
			}
		},
	})

	return serviceCmd
}

// resolveComponents returns the components to operate on. With no argument it
// returns every active component (dbs, rtp); reverse order (stop/uninstall)
// puts rtp first and appends a leftover legacy ATP service when one exists.
func resolveComponents(args []string, reverseOrder bool) []service.Component {
	if len(args) == 1 {
		return []service.Component{service.Component(args[0])}
	}

	if reverseOrder {
		components := []service.Component{service.ComponentRTP, service.ComponentDBS}
		if service.IsServiceInstalled(service.ComponentATP) {
			components = append(components, service.ComponentATP)
		}

		return components
	}

	return []service.Component{service.ComponentDBS, service.ComponentRTP}
}

// skipService reports and swallows registry-state errors so the caller moves
// on to the next component instead of failing.
func skipService(err error, comp service.Component) bool {
	switch {
	case errors.Is(err, service.ErrServiceNotInstalled):
		log.Info("Service is not installed, skipping", "component", comp)
		return true

	case errors.Is(err, service.ErrServiceAlreadyInstalled):
		log.Info("Service is already installed, skipping", "component", comp)
		return true
	}

	return false
}

// handleServiceError handles service management errors with appropriate
// messaging for privilege issues.
func handleServiceError(err error, action string, comp service.Component) {
	if errors.Is(err, service.ErrInsufficientPrivilege) {
		fmt.Fprintln(os.Stderr, "Error:", err)
		fmt.Fprintf(os.Stderr, "Hint: Re-run with 'sudo lmd-ng service %s %s' (Linux/macOS) or from an elevated Administrator prompt (Windows).\n", action, comp)
		os.Exit(1)
	}

	log.Error("Service operation failed", "action", action, "component", comp, "error", err)
	os.Exit(1)
}
