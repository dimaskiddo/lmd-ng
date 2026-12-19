package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

func scanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "LMD-NG On-Demand Scan",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scanPath := args[0]

			// On-demand scan uses the configured main log by default, but can be
			// overridden to a dedicated scan log for easier debugging.
			cfg := cfgMgr.GetConfig()
			lp, _ := cmd.Flags().GetString("log-file")
			if lp != "" {
				log.InitLoggerWithPath(lp, logConfig(cfg.Logging))
			}

			log.Info("Starting on-demand scan", "path", scanPath)

			// Ctrl+C ends the scan but not the summary of alerts held back.
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			// Try to connect to DBS server first
			dbsClient, err := dbs.NewClient(cfg)
			if err != nil {
				log.Warn("Failed to create DBS client, falling back to local scanning", "error", err)
				return runLocalScan(ctx, scanPath)
			}
			defer dbsClient.Close()

			if err := dbsClient.Ping(ctx); err != nil {
				log.Warn("DBS server not reachable, falling back to local scanning", "error", err)
				return runLocalScan(ctx, scanPath)
			}

			log.Info("DBS server connected")

			return runDBSScan(ctx, dbsClient, scanPath)
		},
	}

	cmd.Flags().String("log-file", "", "Log file path (default: config logging.filepath)")

	return cmd
}

// scanTarget is what the two scan modes share: the walker, the quarantine and
// the alert channels.
func scanTarget(cfg *config.Config) (*scanner.Walker, quarantine.Manager, notifier.Notifier, error) {
	walker, err := scanner.NewWalker(cfg)
	if err != nil {
		log.Error("Failed to create scanner walker", "error", err)
		return nil, nil, nil, errReported
	}

	return walker, quarantine.NewQuarantineManager(&cfg.Quarantine), notifier.FromConfig(&cfg.Notification), nil
}

// finishScan flushes the alerts held back and reports how the scan went.
func finishScan(ctx context.Context, n notifier.Notifier, hits int64, err error) error {
	flushAlerts(ctx, n)

	if err != nil {
		log.Error("On-Demand scan failed", "error", err)
		return errReported
	}

	if hits > 0 {
		log.Info("On-Demand scan completed with detections", "total_hits", hits)
	} else {
		log.Info("On-Demand scan completed, no threats detected.")
	}

	return nil
}

// runDBSScan performs an on-demand scan by walking the file tree locally and
// streaming each file to the DBS server for signature matching. Quarantine
// and notification are handled client-side.
func runDBSScan(ctx context.Context, dbsClient *dbs.Client, scanPath string) error {
	cfg := cfgMgr.GetConfig()

	walker, qMgr, n, err := scanTarget(cfg)
	if err != nil {
		return err
	}

	hits, walkErr := scanner.ScanTree(ctx, walker, scanPath, cfg.Scanner.ConcurrencyLimit, dbsClient.ScanFile,
		func(ctx context.Context, path string, results []*scanner.ScanResult) {
			scanner.Respond(ctx, cfg, qMgr, n, path, results, dbsClient.ScanFile)
		})

	return finishScan(ctx, n, hits, walkErr)
}

// runLocalScan performs an on-demand scan using local signature engines. This is
// the fallback path when the DBS server is not running, allowing `lmd-ng scan`
// to work standalone for ad-hoc scans.
func runLocalScan(ctx context.Context, scanPath string) error {
	cfg := cfgMgr.GetConfig()

	engines, err := buildEngines(cfg)
	if err != nil {
		log.Error("Failed to build signature engines", "error", err)
		return errReported
	}

	walker, qMgr, n, err := scanTarget(cfg)
	if err != nil {
		return err
	}

	coordinator := scanner.NewScanCoordinator(cfg, walker, engines)
	results, err := coordinator.StartScan(ctx, scanPath, func(ctx context.Context, path string, results []*scanner.ScanResult) {
		scanner.Respond(ctx, cfg, qMgr, n, path, results, coordinator.ScanFile)
	})

	return finishScan(ctx, n, int64(len(results)), err)
}

// flushAlerts sends the summary of alerts held back by the rate limit: the
// process ends right after, so it would never go out otherwise.
func flushAlerts(ctx context.Context, n notifier.Notifier) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	notifier.Flush(ctx, n)
}
