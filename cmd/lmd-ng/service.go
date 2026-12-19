package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/status"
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

	// add builds one subcommand: each component it names goes through do, in
	// the order resolveComponents gives.
	add := func(use, short, action, past string, valid []string, reverse bool, flags func(*cobra.Command), do func(cmd *cobra.Command, comp service.Component) error) {
		var out outputFlags

		sub := reportCmd(use, short, activeArgs, &out)
		sub.ValidArgs = valid
		sub.RunE = func(cmd *cobra.Command, args []string) error {
			return runReport("LMD-NG Service "+strings.ToUpper(action[:1])+action[1:], &out, func(r *status.Report, sp *status.Spinner) {
				runServiceAction(r, sp, action, past, resolveComponents(args, reverse), func(comp service.Component) error {
					return do(cmd, comp)
				})
			})
		}

		if flags != nil {
			flags(sub)
		}

		serviceCmd.AddCommand(sub)
	}

	add("install [dbs|rtp]", "Install LMD-NG as System Service", "install", "installed", activeComponents, false,
		func(c *cobra.Command) {
			c.Flags().String("log-file", "", "Override the default log file path baked into the installed service(s)")
		},
		func(cmd *cobra.Command, comp service.Component) error {
			cfg := cfgMgr.GetConfig()

			if comp == service.ComponentDBS && cfg.Server.Remote() {
				return errRemoteHost
			}

			// Auto-migrate: the legacy monolithic service may not exist.
			if err := service.UninstallLegacyService(); err != nil {
				log.Debug("Legacy service migration check", "result", err)
			}

			logFile, _ := cmd.Flags().GetString("log-file")
			if logFile == "" {
				logFile = defaultLogFile(cfg, string(comp))
			}

			// The config path is baked into the service arguments, so each
			// service starts with the same explicit config.
			return service.InstallService("", cfgMgr.Viper.ConfigFileUsed(), logFile, comp, cfg.Server.Remote())
		})

	add("uninstall [atp|dbs|rtp]", "Stop and Remove the LMD-NG from System Service", "uninstall", "uninstalled", removeComponents, true, nil,
		func(_ *cobra.Command, comp service.Component) error {
			if err := service.UninstallLegacyService(); err != nil {
				log.Debug("Legacy service migration check", "result", err)
			}

			return service.UninstallService(comp)
		})

	add("start [dbs|rtp]", "Start LMD-NG System Service", "start", "started", activeComponents, false, nil,
		func(_ *cobra.Command, comp service.Component) error { return service.StartService(comp) })

	add("stop [atp|dbs|rtp]", "Stop LMD-NG System Service", "stop", "stopped", removeComponents, true, nil,
		func(_ *cobra.Command, comp service.Component) error { return service.StopService(comp) })

	add("restart [dbs|rtp]", "Restart LMD-NG System Service", "restart", "restarted", activeComponents, false, nil,
		func(_ *cobra.Command, comp service.Component) error { return service.RestartService(comp) })

	return serviceCmd
}

// runServiceAction applies do to each component and reports one item for each.
// A component that is not installed (or already installed) is skipped; any
// other failure stops the run.
func runServiceAction(r *status.Report, sp *status.Spinner, action, past string, components []service.Component, do func(service.Component) error) {
	const sec = "Services"

	for _, comp := range components {
		label := strings.ToUpper(string(comp))

		sp.Set(fmt.Sprintf("Service %s: %s...", action, label))

		err := do(comp)

		switch {
		case err == nil:
			log.Info("Service "+past+" successfully", "component", comp)
			r.Add(sec, label, past, status.Good)

		case errors.Is(err, service.ErrServiceNotInstalled):
			r.Add(sec, label, "not installed, skipped", status.Note)

		case errors.Is(err, service.ErrServiceAlreadyInstalled):
			r.Add(sec, label, "already installed, skipped", status.Note)

		case errors.Is(err, errRemoteHost):
			r.Fail(sec, label, "not installed here", err, err.Error(),
				"Install it on the database server, or remove server.remote_address from this config")
			r.Finish("Service " + action + " failed")

			return

		case errors.Is(err, service.ErrInsufficientPrivilege):
			r.Fail(sec, label, "needs administrator rights", err, err.Error(),
				fmt.Sprintf("sudo lmd-ng service %s %s (Linux/macOS), or run it from an Administrator prompt (Windows)", action, comp))
			r.Finish("Service " + action + " failed")

			return

		default:
			log.Error("Service operation failed", "action", action, "component", comp, "error", err)
			r.Fail(sec, label, "could not be "+past, err,
				"The service manager refused the request.", "Check 'lmd-ng status' and the system service log")
			r.Finish("Service " + action + " failed")

			return
		}
	}

	r.Finish("Services " + past)
}

// errRemoteHost is the refusal to set up a database server on a host that uses
// one elsewhere.
var errRemoteHost = errors.New("this host uses a database server on another machine, so it has no database server of its own")

// resolveComponents returns the components to operate on. With no argument it
// returns every active component (dbs, rtp; only rtp on a host that uses a
// remote database server); reverse order (stop/uninstall) puts rtp first and
// appends a leftover legacy ATP service when one exists.
func resolveComponents(args []string, reverseOrder bool) []service.Component {
	if len(args) == 1 {
		return []service.Component{service.Component(args[0])}
	}

	remote := cfgMgr.GetConfig().Server.Remote()

	if reverseOrder {
		components := []service.Component{service.ComponentRTP}

		// A database server service left from before this host went remote
		// would fail at every boot, so it must still be stopped or removed.
		if !remote || service.IsServiceInstalled(service.ComponentDBS) {
			components = append(components, service.ComponentDBS)
		}

		if service.IsServiceInstalled(service.ComponentATP) {
			components = append(components, service.ComponentATP)
		}

		return components
	}

	if remote {
		return []service.Component{service.ComponentRTP}
	}

	return []service.Component{service.ComponentDBS, service.ComponentRTP}
}
