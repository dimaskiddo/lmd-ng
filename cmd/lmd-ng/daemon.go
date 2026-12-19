package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"time"

	kservice "github.com/kardianos/service"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/desktop"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/scheduler"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

// buildEngines creates the full set of signature engines from the current
// configuration. This function is used both at startup and during hot-reload.
func buildEngines(cfg *config.Config) ([]scanner.SignatureEngine, error) {
	lmdScanner, err := scanner.NewLMDSignatureScanner(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create LMD signature scanner: %w", err)
	}
	engines := []scanner.SignatureEngine{lmdScanner}

	if cfg.Scanner.ClamAVEnabled {
		clamEngine, clamErr := scanner.NewClamAVSignatureEngine(cfg)
		if clamErr != nil {
			log.Warn("Failed to create ClamAV engine, continuing without it", "error", clamErr)
		} else {
			engines = append(engines, clamEngine)
		}
	}

	return engines, nil
}

// componentFunc runs one daemon component until ctx is cancelled or it fails.
type componentFunc func(ctx context.Context, cfg *config.Config) error

// runDBS runs the Database Signature Service and its update scheduler.
func runDBS(ctx context.Context, cfg *config.Config) error {
	engines, err := buildEngines(cfg)
	if err != nil {
		return fmt.Errorf("failed to create signature engines: %w", err)
	}

	server, err := dbs.NewServer(cfg, engines)
	if err != nil {
		return fmt.Errorf("failed to create DBS server: %w", err)
	}

	server.EngineFactory = buildEngines

	updateSched, err := scheduler.NewUpdateScheduler(cfg, updater.NewUpdater(cfg), server)
	if err != nil {
		server.Shutdown()
		return fmt.Errorf("failed to create update scheduler: %w", err)
	}

	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		updateSched.Start(gctx)
		return nil
	})

	g.Go(func() error {
		if err := server.Serve(gctx); err != nil {
			return fmt.Errorf("DBS server error: %w", err)
		}
		return nil
	})

	g.Go(func() error {
		<-gctx.Done()
		updateSched.Stop()
		server.Shutdown()
		return nil
	})

	log.Info("LMD-NG DBS (Database Signature Service) started")
	return g.Wait()
}

// runRTP runs the Real-Time Protector and its scan scheduler.
func runRTP(ctx context.Context, cfg *config.Config) error {
	var extra []notifier.Notifier

	if d := cfg.Notification.Desktop; d.Enabled {
		feed, err := desktop.NewFeed(d.SocketPath, d.Users)
		if err != nil {
			log.Warn("Desktop popups are off: the alert socket could not be opened", "error", err)
		} else {
			// The feed outlives ctx: the final summary is sent after it ends.
			go feed.Serve(context.WithoutCancel(ctx))
			defer feed.Close()

			extra = append(extra, feed)
		}
	}

	n := notifier.FromConfig(&cfg.Notification, extra...)

	defer func() {
		flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()

		notifier.Flush(flushCtx, n)
	}()

	rtpSvc, err := rtp.NewRTP(cfg, n)
	if err != nil {
		return fmt.Errorf("failed to create RTP: %w", err)
	}

	dbsClient, err := dbs.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("failed to create DBS client for scan scheduler: %w", err)
	}
	defer dbsClient.Close()

	scanSched, err := scheduler.NewScanScheduler(cfg, dbsClient, quarantine.NewQuarantineManager(&cfg.Quarantine), n)
	if err != nil {
		return fmt.Errorf("failed to create scan scheduler: %w", err)
	}

	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		scanSched.Start(gctx)
		return nil
	})

	g.Go(func() error {
		if err := rtpSvc.Start(gctx); err != nil && !errors.Is(err, context.Canceled) {
			return fmt.Errorf("RTP error: %w", err)
		}
		return nil
	})

	g.Go(func() error {
		<-gctx.Done()
		scanSched.Stop()
		if err := rtpSvc.Stop(); err != nil {
			log.Warn("Failed to stop RTP cleanly", "error", err)
		}
		return nil
	})

	log.Info("LMD-NG RTP (Real-Time Protector) started")
	return g.Wait()
}

// runBoth runs DBS and RTP in one process; either failing stops both.
func runBoth(ctx context.Context, cfg *config.Config) error {
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return runDBS(gctx, cfg) })
	g.Go(func() error { return runRTP(gctx, cfg) })

	log.Info("LMD-NG Daemon started (DBS + RTP)")
	return g.Wait()
}

// runWithReload runs component and restarts it with the new configuration on
// SIGHUP or when the config file changes. A config that fails to load or
// validate is rejected and the running component is left untouched.
func runWithReload(ctx context.Context, name string, logPath func(*config.Config) string, component componentFunc) error {
	hup := make(chan os.Signal, 1)
	signalHangup(hup)
	defer signal.Stop(hup)

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()

	changed := watchConfig(watchCtx, cfgMgr.Viper.ConfigFileUsed())

	// A save that changes no setting restarts nothing, unless the operator
	// asked for it with SIGHUP.
	reload := func(why string, always bool) bool {
		log.Info(why)

		running := cfgMgr.GetConfig()

		if err := cfgMgr.ReloadConfig(); err != nil {
			log.Error("Failed to reload configuration, keeping the running one", "error", err)
			return false
		}

		if !always && reflect.DeepEqual(running, cfgMgr.GetConfig()) {
			log.Info("Configuration file saved with no change in settings, nothing to restart")
			return false
		}

		if err := protocol.EnsureCerts(cfgMgr.GetConfig()); err != nil {
			log.Warn("Failed to ensure TLS certificates", "error", err)
		}

		log.Info("Restarting component with the new configuration", "component", name)

		return true
	}

	// The caller initialized logging for the first run; later runs pick up
	// logging settings from the reloaded config.
	for first := true; ; first = false {
		cfg := cfgMgr.GetConfig()
		if !first {
			log.InitLoggerWithPath(logPath(cfg), logConfig(cfg.Logging))
			runtime.GOMAXPROCS(cfg.Scanner.CPULimit)
		}

		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)

		go func() { done <- component(runCtx, cfg) }()

		restart := false
		for !restart {
			select {
			case err := <-done:
				cancel()
				return err

			case <-hup:
				restart = reload("Received SIGHUP, reloading configuration...", true)

			case <-changed:
				restart = reload("Configuration file changed, reloading configuration...", false)

			case <-ctx.Done():
				log.Info("LMD-NG shutting down...", "component", name)
				err := <-done
				cancel()
				return err
			}
		}

		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	}
}

// runDaemon is the shared entry point of every daemon subcommand: it applies
// the common shutdown handling and, with --service on Windows, runs under the
// service control manager.
func runDaemon(cmd *cobra.Command, name string, logPath func(*config.Config) string, comp service.Component, component componentFunc) {
	svcMode, _ := cmd.Flags().GetBool("service")

	body := func(ctx context.Context) error {
		return runWithReload(ctx, name, logPath, component)
	}

	var err error
	if svcMode && runtime.GOOS == "windows" {
		err = service.RunAsService(comp, body)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		err = body(ctx)
	}

	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("LMD-NG component failed", "component", name, "error", err)
		os.Exit(1)
	}
}

func daemonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "LMD-NG Daemon Services",
		Long: `Start LMD-NG daemon services.

Without a subcommand, starts both DBS (Database Signature Service) and RTP
(Real-Time Protector) in a single process for convenience.

With server.remote_address set, this host uses a database server on another
machine and only RTP is started.

Subcommands:
  dbs   Start only the Database Signature Service (server)
  rtp   Start only the Real-Time Protector (client)`,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()

			logPath := logPathFor(cmd, "daemon")
			log.InitLoggerWithPath(logPath(cfg), logConfig(cfg.Logging))

			// With a database server elsewhere this host runs the protector only.
			if cfg.Server.Remote() {
				runDaemon(cmd, "daemon", logPath, service.ComponentRTP, runRTP)
				return
			}

			runDaemon(cmd, "daemon", logPath, service.ComponentDBS, runBoth)
		},
	}

	cmd.Flags().String("log-file", "", "Log file path (default: config logging.filepath)")

	cmd.AddCommand(dbsCmd())
	cmd.AddCommand(rtpCmd())
	cmd.AddCommand(atpCmd())

	return cmd
}

func dbsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dbs",
		Short: "Start the Database Signature Service (server)",
		Long: `Start the centralized Database Signature Service (DBS).

DBS loads all malware signature databases into memory once and listens for scan
requests from clients (RTP, on-demand scan) over an encrypted socket connection.
Signature reload is triggered via socket command from 'lmd-ng update'.`,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()

			logPath := logPathFor(cmd, "dbs")
			log.InitLoggerWithPath(logPath(cfg), logConfig(cfg.Logging))

			if cfg.Server.Remote() {
				log.Error("This host uses the database server at " + cfg.Server.RemoteAddress + "; run 'lmd-ng daemon dbs' on that machine, or remove server.remote_address here")
				os.Exit(1)
			}

			// When run as an OS service, fail if a required service is not running.
			if svcMode, _ := cmd.Flags().GetBool("service"); svcMode {
				if err := verifyDependencies(cfg, service.ComponentDBS); err != nil {
					log.Error("DBS dependency check failed", "error", err)
					os.Exit(1)
				}
			}

			runDaemon(cmd, "dbs", logPath, service.ComponentDBS, runDBS)
		},
	}

	cmd.Flags().String("log-file", "", "Log file path (default: <logs_dir>/lmd-ng-dbs.log)")
	cmd.Flags().Bool("service", false, "Running as OS service (internal)")

	return cmd
}

func rtpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rtp",
		Short: "Start the Real-Time Protector (client)",
		Long: `Start the Real-Time Protector (RTP) client service.

RTP monitors file system events (FSEvents on macOS, fsnotify on Linux/Windows)
and streams modified files to the DBS server for signature matching. It handles
quarantine locally. The DBS server must be running before starting RTP.`,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()

			logPath := logPathFor(cmd, "rtp")
			log.InitLoggerWithPath(logPath(cfg), logConfig(cfg.Logging))

			// When run as an OS service, fail if DBS is not running.
			if svcMode, _ := cmd.Flags().GetBool("service"); svcMode {
				if err := verifyDependencies(cfg, service.ComponentRTP); err != nil {
					log.Error("RTP dependency check failed", "error", err)
					os.Exit(1)
				}
			}

			runDaemon(cmd, "rtp", logPath, service.ComponentRTP, runRTP)
		},
	}

	cmd.Flags().String("log-file", "", "Log file path (default: <logs_dir>/lmd-ng-rtp.log)")
	cmd.Flags().Bool("service", false, "Running as OS service (internal)")

	return cmd
}

// atpCmd is a hidden stub so a leftover lmd-ng-atp service created by an older
// release exits cleanly instead of failing on unknown arguments.
func atpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "atp",
		Short:  "Removed: Anti-Tamper Protection",
		Hidden: true,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()

			log.InitLoggerWithPath(logPathFor(cmd, "atp")(cfg), logConfig(cfg.Logging))

			log.Warn("ATP (Anti-Tamper Protection) has been removed; run 'lmd-ng service uninstall atp' to remove this leftover service")
		},
	}

	cmd.Flags().String("log-file", "", "Log file path")
	cmd.Flags().Bool("service", false, "Running as OS service (internal)")

	return cmd
}

// defaultLogFile returns the default per-component log file path under the
// configured logs directory (e.g. <logs_dir>/lmd-ng-dbs.log).
func defaultLogFile(cfg *config.Config, component string) string {
	return filepath.Join(cfg.App.LogsDir, "lmd-ng-"+component+".log")
}

// logPathFor returns where a daemon component logs: --log-file when given,
// otherwise the combined daemon's configured file or the component's own file
// under logs_dir. A reload asks again, so a changed setting takes effect.
func logPathFor(cmd *cobra.Command, component string) func(*config.Config) string {
	flag, _ := cmd.Flags().GetString("log-file")

	return func(cfg *config.Config) string {
		switch {
		case flag != "":
			return flag
		case component == "daemon":
			return cfg.Logging.FilePath
		default:
			return defaultLogFile(cfg, component)
		}
	}
}

// verifyDependencies checks that all required services for a component are
// running before the component starts. Returns nil if satisfied, or an error
// describing the missing dependency. Only enforced when running as an OS
// service (--service), where components run in separate processes.
func verifyDependencies(cfg *config.Config, comp service.Component) error {
	required := service.RequiredServices(comp, cfg.Server.Remote())
	if len(required) == 0 {
		return nil
	}

	for _, dep := range required {
		status, err := service.StatusService(dep)
		if err != nil {
			return fmt.Errorf("cannot verify required service %q: %w", dep, err)
		}
		if status == nil || *status != kservice.StatusRunning {
			return fmt.Errorf("required service %q is not running (status: %s)", dep, statusName(status))
		}
	}

	return nil
}

// statusName formats a kservice status for error messages, defaulting to
// "unknown" when the status is nil.
func statusName(status *kservice.Status) string {
	if status == nil {
		return "unknown"
	}
	switch *status {
	case kservice.StatusRunning:
		return "running"
	case kservice.StatusStopped:
		return "stopped"
	default:
		return "unknown"
	}
}
