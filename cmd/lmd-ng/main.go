package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"runtime"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

var (
	cfgFile string
	cfgMgr  *config.Manager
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
	}
}

func main() {
	rootCmd := &cobra.Command{
		Use:   "lmd-ng",
		Short: "Linux Malware Detect Next Generation (LMD-NG)",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// Loaded here, not in main: --config is only known after cobra
			// has parsed the flags.
			var err error
			cfgMgr, err = config.NewConfigManager(cfgFile)
			if err != nil {
				return fmt.Errorf("failed to load configuration: %w", err)
			}

			log.InitLogger(logConfig(cfgMgr.GetConfig().Logging))

			cfg := cfgMgr.GetConfig()

			numCPU := runtime.NumCPU()
			cpuLimit := cfg.Scanner.CPULimit

			if cpuLimit <= 0 {
				// Default to half of the total cores if not specified or set to 0
				cpuLimit = numCPU / 2
			} else if cpuLimit > numCPU {
				cpuLimit = numCPU
			}

			// Ensure at least 1 core is used
			if cpuLimit < 1 {
				cpuLimit = 1
			}

			// Strictly limit the Go runtime to the calculated CPU cores
			runtime.GOMAXPROCS(cpuLimit)

			// Update the config so other parts of the app can use the actual limit
			cfg.Scanner.CPULimit = cpuLimit
			log.Debug("CPU limit configured", "cpu_limit", cpuLimit, "total_cores", numCPU)

			// Auto-create all required directories on every startup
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
			if cmdName == "scan" || cmdName == "daemon" || cmdName == "dbs" {
				if !config.HasSignatures(cfg) {
					log.Info("No signature databases found, performing initial update")

					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()

					updaterSvc := updater.NewUpdater(cfg)
					if _, err := updaterSvc.Update(ctx); err != nil {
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
	rootCmd.AddCommand(quarantineCmd())
	rootCmd.AddCommand(statusCmd())
	rootCmd.AddCommand(versionCmd())

	// Use slog.Default() here (not internal/log) because the internal logger
	// may not be active after rootCmd.Execute returns during shutdown.
	if err := rootCmd.Execute(); err != nil {
		slog.Default().Error("CLI execution failed", "error", err)
		os.Exit(1)
	}
}
