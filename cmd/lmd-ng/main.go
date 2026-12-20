package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

// checkFailure is the exit code of a --check run that could not run at all, as
// opposed to 1 (something is worth a look) and 2 (protection is down).
const checkFailure = 3

// listLabelMax bounds a file name or note shown in a list: they come from the
// files themselves.
const listLabelMax = 4096

var (
	cfgFile string
	cfgMgr  *config.Manager

	// failCode is the exit code when a command fails.
	failCode = 1

	// errReported is returned by a command that already told the user what went
	// wrong, on screen or in the log; main only sets the exit status.
	errReported = errors.New("command failed")

	// consoleOut receives the on-screen log. Commands that print JSON on stdout
	// move it to stderr, so stdout stays machine-readable.
	consoleOut io.Writer = os.Stdout
)

// logConfig converts a config.LoggingConfig into the logger package's Config,
// mapping the shared rotation settings. Each daemon component and the scan
// command builds one of these from the loaded config, then passes a custom
// file path to InitLoggerWithPath to split logs per component.
func logConfig(lc config.LoggingConfig) *log.Config {
	return &log.Config{
		Level:      lc.Level,
		Output:     lc.Output,
		FilePath:   lc.FilePath,
		MaxSize:    lc.MaxSize,
		MaxBackups: lc.MaxBackups,
		MaxAge:     lc.MaxAge,
		Compress:   lc.Compress,
		Console:    consoleOut,
	}
}

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "lmd-ng",
		Short:         "Linux Malware Detect Next Generation (LMD-NG)",
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if f := cmd.Flags().Lookup("check"); f != nil && f.Value.String() == "true" {
				failCode = checkFailure
			}

			asJSON := false
			if f := cmd.Flags().Lookup("json"); f != nil && f.Value.String() == "true" {
				asJSON = true
				consoleOut = os.Stderr
			}

			isReport := cmd.Annotations[reportAnnotation] == "true"
			if isReport {
				consoleOut = io.Discard
			}

			// Loaded here, not in main: --config is only known after cobra
			// has parsed the flags.
			var err error
			cfgMgr, err = config.NewConfigManager(cfgFile)
			if err != nil {
				return fmt.Errorf("failed to load configuration: %w", err)
			}

			log.InitLogger(logConfig(cfgMgr.GetConfig().Logging))

			cfg := cfgMgr.GetConfig()

			runtime.GOMAXPROCS(cfg.Scanner.CPULimit)
			log.Debug("CPU limit configured", "cpu_limit", cfg.Scanner.CPULimit, "total_cores", runtime.NumCPU())

			if err := config.EnsureDirectories(cfg); err != nil {
				return fmt.Errorf("failed to create application directories: %w", err)
			}

			// Auto-generate TLS certificates on any command invocation
			// (including 'version') if they don't already exist.
			if err := protocol.EnsureCerts(cfg); err != nil {
				log.Warn("Failed to ensure TLS certificates", "error", err)
			}

			// For commands that need signatures (scan, daemon/dbs), force
			// initial update if no signature databases exist yet.
			// RTP doesn't own signatures — it delegates to DBS.
			cmdName := cmd.Name()
			// A host that uses a remote database server keeps no signatures.
			if (cmdName == "scan" || cmdName == "daemon" || cmdName == "dbs") && !cfg.Server.Remote() {
				if !config.HasSignatures(cfg) {
					log.Info("No signature databases found, performing initial update")

					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()

					// The report command shows nothing until it ends, and this
					// download is the long part of a first run.
					var sp *status.Spinner
					if isReport && !asJSON {
						sp = status.StartSpinner(os.Stderr, "Downloading signatures for the first time...")
					}

					updaterSvc := updater.NewUpdater(cfg)
					_, err := updaterSvc.Update(ctx)
					sp.Stop()

					if err != nil {
						log.Error("Initial signature update failed", "error", err)
						return fmt.Errorf("initial signature update failed: %w", err)
					}

					log.Info("Initial signature update completed successfully")
				}
			}

			return nil
		},
	}

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "path to configuration file (default is config.yaml in current dir, /etc/lmd-ng/, /usr/local/etc/lmd-ng/, or /usr/local/lmd-ng/)")

	rootCmd.AddCommand(daemonCmd())
	rootCmd.AddCommand(scanCmd())
	rootCmd.AddCommand(updateCmd())
	rootCmd.AddCommand(upgradeCmd())
	rootCmd.AddCommand(serviceCmd())
	rootCmd.AddCommand(rtpControlCmd())
	rootCmd.AddCommand(hookScanCmd())
	rootCmd.AddCommand(quarantineCmd())
	rootCmd.AddCommand(allowCmd())
	rootCmd.AddCommand(certCmd())
	rootCmd.AddCommand(configCmd())
	rootCmd.AddCommand(statusCmd())
	rootCmd.AddCommand(doctorCmd())
	rootCmd.AddCommand(desktopCmd())
	rootCmd.AddCommand(versionCmd())

	rootCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })
	markUsageErrors(rootCmd)

	return rootCmd
}

func main() {
	if failed, err := newRootCmd().ExecuteC(); err != nil {
		var exit exitError
		if errors.As(err, &exit) {
			os.Exit(exit.code)
		}

		if !errors.Is(err, errReported) {
			printFailure(failed, err)
		}

		os.Exit(failCode)
	}
}
