package main

import (
	"context"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

func scanCmd() *cobra.Command {
	var scanPath string
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "LMD-NG On-Demand Scan",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			scanPath = args[0]

			// On-demand scan uses the configured main log by default, but can be
			// overridden to a dedicated scan log for easier debugging.
			cfg := cfgMgr.GetConfig()
			lp, _ := cmd.Flags().GetString("log-file")
			if lp != "" {
				log.InitLoggerWithPath(lp, logConfig(cfg.Logging))
			}

			log.Info("Starting on-demand scan", "path", scanPath)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			// Try to connect to DBS server first
			dbsClient, err := dbs.NewClient(cfg)
			if err != nil {
				log.Warn("Failed to create DBS client, falling back to local scanning", "error", err)
				runLocalScan(ctx, scanPath)
				return
			}

			if err := dbsClient.Ping(ctx); err != nil {
				log.Warn("DBS server not reachable, falling back to local scanning", "error", err)
				runLocalScan(ctx, scanPath)
				return
			}

			log.Info("DBS server connected")
			runDBSScan(ctx, dbsClient, scanPath)
		},
	}

	cmd.Flags().String("log-file", "", "Log file path (default: config logging.filepath)")

	return cmd
}

// runDBSScan performs an on-demand scan by walking the file tree locally and
// streaming each file to the DBS server for signature matching. Quarantine
// and notification are handled client-side.
func runDBSScan(ctx context.Context, dbsClient *dbs.Client, scanPath string) {
	cfg := cfgMgr.GetConfig()

	walker, err := scanner.NewWalker(cfg)
	if err != nil {
		log.Error("Failed to create scanner walker", "error", err)
		os.Exit(1)
	}

	qMgr := quarantine.NewQuarantineManager(&cfg.Quarantine)
	n := notifier.FromConfig(&cfg.Notification)

	totalHits, walkErr := scanner.ScanTree(ctx, walker, scanPath, cfg.Scanner.ConcurrencyLimit, dbsClient.ScanFile,
		func(ctx context.Context, path string, results []*scanner.ScanResult) {
			scanner.Respond(ctx, cfg, qMgr, n, path, results)
		})

	flushAlerts(ctx, n)

	if walkErr != nil {
		log.Error("On-Demand scan walk failed", "error", walkErr)
		os.Exit(1)
	}

	if totalHits > 0 {
		log.Info("On-Demand scan completed with detections", "total_hits", totalHits)
	} else {
		log.Info("On-Demand scan completed, no threats detected.")
	}
}

// runLocalScan performs an on-demand scan using local signature engines. This is
// the fallback path when the DBS server is not running, allowing `lmd-ng scan`
// to work standalone for ad-hoc scans.
func runLocalScan(ctx context.Context, scanPath string) {
	cfg := cfgMgr.GetConfig()

	engines, err := buildEngines(cfg)
	if err != nil {
		log.Error("Failed to build signature engines", "error", err)
		os.Exit(1)
	}

	walker, err := scanner.NewWalker(cfg)
	if err != nil {
		log.Error("Failed to create LMD scanner walker", "error", err)
		os.Exit(1)
	}

	qMgr := quarantine.NewQuarantineManager(&cfg.Quarantine)
	n := notifier.FromConfig(&cfg.Notification)

	coordinator := scanner.NewScanCoordinator(cfg, walker, engines)
	results, err := coordinator.StartScan(ctx, scanPath, func(ctx context.Context, path string, results []*scanner.ScanResult) {
		scanner.Respond(ctx, cfg, qMgr, n, path, results)
	})
	flushAlerts(ctx, n)

	if err != nil {
		log.Error("On-Demand scan failed", "error", err)
		os.Exit(1)
	}

	if len(results) > 0 {
		log.Info("On-Demand scan completed with detections", "total_hits", len(results))
	} else {
		log.Info("On-Demand scan completed, no threats detected.")
	}
}

// flushAlerts sends the summary of alerts held back by the rate limit: the
// process ends right after, so it would never go out otherwise.
func flushAlerts(ctx context.Context, n notifier.Notifier) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	notifier.Flush(ctx, n)
}
