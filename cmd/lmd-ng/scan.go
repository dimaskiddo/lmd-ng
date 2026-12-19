package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// maxListedDetections bounds the detections shown on screen; the log has them all.
const maxListedDetections = 100

func scanCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("scan <path>", "LMD-NG On-Demand Scan", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		// On-demand scan uses the configured main log by default, but can be
		// overridden to a dedicated scan log for easier debugging.
		cfg := cfgMgr.GetConfig()
		if lp, _ := cmd.Flags().GetString("log-file"); lp != "" {
			log.InitLoggerWithPath(lp, logConfig(cfg.Logging))
		}

		return runReport("LMD-NG scan", &out, func(r *status.Report, sp *status.Spinner) {
			runScan(r, sp, cfg, args[0])
		})
	}

	cmd.Flags().String("log-file", "", "Log file path (default: config logging.filepath)")

	return cmd
}

// detection is one file the scan found something in, and what was done about it.
type detection struct {
	path, signature string
	action          scanner.Action
}

// scanRecorder collects the detections of a running scan. Respond is called
// from the scan workers, so it locks.
type scanRecorder struct {
	sp *status.Spinner

	mu   sync.Mutex
	list []detection
}

func (s *scanRecorder) respond(ctx context.Context, cfg *config.Config, qm quarantine.Manager, n notifier.Notifier,
	path string, results []*scanner.ScanResult, rescan scanner.FileScanFunc) {

	action := scanner.Respond(ctx, cfg, qm, n, path, results, rescan)

	name := ""
	if len(results) > 0 {
		name = results[0].SignatureName
	}

	s.mu.Lock()
	s.list = append(s.list, detection{path: path, signature: name, action: action})
	found := len(s.list)
	s.mu.Unlock()

	s.sp.Set(fmt.Sprintf("Scanning... %s found so far", countOf(found, "threat", "threats")))
}

func runScan(r *status.Report, sp *status.Spinner, cfg *config.Config, scanPath string) {
	const sec = "Scan"

	log.Info("Starting on-demand scan", "path", scanPath)

	// Ctrl+C ends the scan but not the summary of alerts held back.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rec := &scanRecorder{sp: sp}
	started := time.Now()
	checkedBy := "database server"

	hits, err := scanThroughDBS(ctx, cfg, scanPath, rec)
	if errors.Is(err, errDBSUnavailable) && !cfg.Server.Remote() {
		checkedBy = "local signatures"
		hits, err = scanLocally(ctx, cfg, scanPath, rec)
	}

	// A host that uses a remote database server has no signatures to fall back on.
	if cfg.Server.Remote() {
		checkedBy = "database server at " + cfg.Server.RemoteAddress
	}

	r.Add(sec, "Path", util.CleanLabel(scanPath, listLabelMax), status.Note)
	r.Add(sec, "Checked by", checkedBy, status.Note)
	r.Add(sec, "Took", time.Since(started).Round(time.Millisecond).String(), status.Note)

	switch {
	case errors.Is(err, context.Canceled):
		r.Add(sec, "Result", "stopped before it finished", status.Warn).Fix = "Run the scan again to check the rest"

	case errors.Is(err, errDBSUnavailable):
		log.Error("On-Demand scan failed: the database server is not reachable", "error", err)
		r.ServerProblem(cfg.Server.RemoteAddress, sec, "Database server", "not reachable", status.Fail, err, "scan")

	case err != nil:
		log.Error("On-Demand scan failed", "error", err)
		r.Fail(sec, "Result", "failed", err, "The scan could not finish, so the files were not all checked.",
			"Run 'lmd-ng status' to see whether the database server is healthy")
	}

	handled := listDetections(r, rec.list)

	switch {
	case err != nil && !errors.Is(err, context.Canceled):
		r.Finish("Scan failed")

	case hits > 0:
		log.Info("On-Demand scan completed with detections", "total_hits", hits)
		r.Finish(fmt.Sprintf("%s found (%d handled)", countOf(int(hits), "threat", "threats"), handled))

	case errors.Is(err, context.Canceled):
		r.Finish("Scan stopped early, no threats found so far")

	default:
		log.Info("On-Demand scan completed, no threats detected.")
		r.Add(sec, "Threats", "none", status.Good)
		r.Finish("No threats found")
	}
}

// listDetections adds the detections to r and returns how many were handled
// (quarantined or cleaned). A file only reported is left for the operator.
func listDetections(r *status.Report, list []detection) (handled int) {
	const sec = "Detections"

	for i, d := range list {
		if d.action != scanner.ActionNone {
			handled++
		}

		if i >= maxListedDetections {
			continue
		}

		path := util.CleanLabel(d.path, listLabelMax)
		value := path + "  " + util.CleanLabel(d.signature, 256)

		switch d.action {
		case scanner.ActionQuarantined:
			r.Add(sec, "Quarantined", value, status.Note)

		case scanner.ActionCleaned:
			r.Add(sec, "Cleaned", value, status.Note)

		default:
			it := r.Add(sec, "Reported", value, status.Warn)
			it.Why = "The file was reported and left where it is."
			it.Fix = "lmd-ng quarantine add " + path
		}
	}

	if len(list) > maxListedDetections {
		r.Add(sec, "More", fmt.Sprintf("and %d more, see the log", len(list)-maxListedDetections), status.Note)
	}

	return handled
}

// errDBSUnavailable means no database server answered, so nothing was scanned.
var errDBSUnavailable = errors.New("database server is not reachable")

// scanTarget is what the two scan modes share: the walker, the quarantine and
// the alert channels.
func scanTarget(cfg *config.Config) (*scanner.Walker, quarantine.Manager, notifier.Notifier, error) {
	walker, err := scanner.NewWalker(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create scanner walker: %w", err)
	}

	return walker, quarantine.NewQuarantineManager(&cfg.Quarantine), notifier.FromConfig(&cfg.Notification), nil
}

// scanThroughDBS walks the file tree locally and streams each file to the DBS
// server for signature matching. Quarantine and notification are handled
// client-side. It returns errDBSUnavailable when the server cannot be used.
func scanThroughDBS(ctx context.Context, cfg *config.Config, scanPath string, rec *scanRecorder) (int64, error) {
	client, err := dbs.NewClient(cfg)
	if err != nil {
		log.Warn("Failed to create DBS client", "error", err)
		return 0, fmt.Errorf("%w: %w", errDBSUnavailable, err)
	}
	defer client.Close()

	if err := client.Ping(ctx); err != nil {
		log.Warn("DBS server not reachable", "error", err)
		return 0, fmt.Errorf("%w: %w", errDBSUnavailable, err)
	}

	log.Info("DBS server connected")

	walker, qMgr, n, err := scanTarget(cfg)
	if err != nil {
		return 0, err
	}

	hits, walkErr := scanner.ScanTree(ctx, walker, scanPath, cfg.Scanner.ConcurrencyLimit, client.ScanFile,
		func(ctx context.Context, path string, results []*scanner.ScanResult) {
			rec.respond(ctx, cfg, qMgr, n, path, results, client.ScanFile)
		})

	flushAlerts(ctx, n)

	return hits, walkErr
}

// scanLocally scans with local signature engines: the way `lmd-ng scan` works
// when no database server is running.
func scanLocally(ctx context.Context, cfg *config.Config, scanPath string, rec *scanRecorder) (int64, error) {
	log.Info("Scanning with local signatures")

	engines, err := buildEngines(cfg)
	if err != nil {
		return 0, fmt.Errorf("failed to build signature engines: %w", err)
	}

	walker, qMgr, n, err := scanTarget(cfg)
	if err != nil {
		return 0, err
	}

	coordinator := scanner.NewScanCoordinator(cfg, walker, engines)

	results, err := coordinator.StartScan(ctx, scanPath, func(ctx context.Context, path string, results []*scanner.ScanResult) {
		rec.respond(ctx, cfg, qMgr, n, path, results, coordinator.ScanFile)
	})

	flushAlerts(ctx, n)

	return int64(len(results)), err
}

// flushAlerts sends the summary of alerts held back by the rate limit: the
// process ends right after, so it would never go out otherwise.
func flushAlerts(ctx context.Context, n notifier.Notifier) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	notifier.Flush(ctx, n)
}
