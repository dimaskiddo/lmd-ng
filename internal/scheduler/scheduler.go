package scheduler

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/throttle"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

// EngineReloader is the interface for reloading signature engines.
// Implemented by the DBS server.
type EngineReloader interface {
	ReloadEngines() error
}

const scanJobTimeout = 2 * time.Hour

// cronLogger routes cron's own diagnostics (recovered panics, skipped runs)
// through slog instead of the standard library logger.
type cronLogger struct{}

func (cronLogger) Info(msg string, keysAndValues ...any) { log.Debug(msg, keysAndValues...) }

func (cronLogger) Error(err error, msg string, keysAndValues ...any) {
	log.Error(msg, append(keysAndValues, "error", err)...)
}

// UpdateScheduler manages the periodic signature update job. It lives with the
// DBS server since it owns the signature data.
type UpdateScheduler struct {
	cron     *cron.Cron
	updater  *updater.Updater
	reloader EngineReloader
	ctx      context.Context // set by Start; jobs end with it
	stopOnce sync.Once
}

// NewUpdateScheduler creates and initializes the update scheduler.
func NewUpdateScheduler(cfg *config.Config, u *updater.Updater, reloader EngineReloader) (*UpdateScheduler, error) {
	sched := &UpdateScheduler{
		cron:     cron.New(cron.WithChain(cron.Recover(cronLogger{}), cron.SkipIfStillRunning(cronLogger{}))),
		updater:  u,
		reloader: reloader,
		ctx:      context.Background(),
	}

	if cfg.Scheduler.UpdateInterval != "" {
		var err error
		_, err = sched.cron.AddFunc(cfg.Scheduler.UpdateInterval, func() {
			log.Info("Running scheduled update job")

			changed, err := sched.updater.Update(sched.ctx)
			if err != nil {
				log.Error("Scheduled update job finished with errors", "error", err)
			}

			// Reload only when something changed: rebuilding engines is costly.
			if changed && sched.reloader != nil && sched.ctx.Err() == nil {
				if err := sched.reloader.ReloadEngines(); err != nil {
					log.Error("Failed to reload engines after update", "error", err)
				}
			}
		})

		if err != nil {
			return nil, fmt.Errorf("failed to schedule update job: %w", err)
		}

		log.Info("Scheduled update job", "interval", cfg.Scheduler.UpdateInterval)
	}

	return sched, nil
}

// Start runs the update scheduler until ctx ends, then stops it.
func (s *UpdateScheduler) Start(ctx context.Context) {
	log.Info("LMD-NG update scheduler started")

	s.ctx = ctx
	s.cron.Start()

	<-ctx.Done()
	s.Stop()
}

// Stop stops the scheduler and waits for a running job, which ends with the
// context given to Start. It is safe to call more than once.
func (s *UpdateScheduler) Stop() {
	s.stopOnce.Do(func() {
		log.Info("Stopping LMD-NG update scheduler")
		<-s.cron.Stop().Done()
	})
}

// ScanScheduler manages the periodic scan job. It lives with the RTP client
// since it triggers scan walks that stream files to DBS.
type ScanScheduler struct {
	cron       *cron.Cron
	dbsClient  *dbs.Client
	quarantine quarantine.Manager
	notifier   notifier.Notifier
	gate       *throttle.Gate
	ctx        context.Context // set by Start; jobs end with it
	stopOnce   sync.Once
}

// NewScanScheduler creates and initializes the scan scheduler. Detections are
// quarantined (when enabled) and reported through n.
func NewScanScheduler(cfg *config.Config, dbsClient *dbs.Client, qm quarantine.Manager, n notifier.Notifier) (*ScanScheduler, error) {
	sched := &ScanScheduler{
		cron:       cron.New(cron.WithChain(cron.Recover(cronLogger{}), cron.SkipIfStillRunning(cronLogger{}))),
		dbsClient:  dbsClient,
		quarantine: qm,
		notifier:   n,
		gate:       throttle.New(cfg.Scanner.MaxLoad),
		ctx:        context.Background(),
	}

	if cfg.Scheduler.ScanInterval != "" {
		if _, err := sched.cron.AddFunc(cfg.Scheduler.ScanInterval, func() { sched.runScan(cfg) }); err != nil {
			return nil, fmt.Errorf("failed to schedule scan job: %w", err)
		}

		log.Info("Scheduled scan job", "interval", cfg.Scheduler.ScanInterval)
	}

	return sched, nil
}

// runScan walks every monitored path and streams each file to DBS.
func (s *ScanScheduler) runScan(cfg *config.Config) {
	log.Info("Running scheduled scan job")

	ctx, cancel := context.WithTimeout(s.ctx, scanJobTimeout)
	defer cancel()

	walker, err := scanner.NewWalker(cfg)
	if err != nil {
		log.Error("Scheduled scan job failed to create walker", "error", err)
		return
	}

	for _, root := range cfg.Monitor.Paths {
		log.Info("Scanning path via DBS", "path", root)

		hits, err := scanner.ScanTree(ctx, walker, root, cfg.Scanner.ConcurrencyLimit, s.scanFile,
			func(ctx context.Context, path string, results []*scanner.ScanResult) {
				scanner.Respond(ctx, cfg, s.quarantine, s.notifier, path, results, s.scanFile)
			})
		if err != nil {
			log.Error("Scheduled scan job failed", "path", root, "error", err)
			if ctx.Err() != nil {
				return
			}
			continue
		}

		log.Info("Scheduled scan of path completed", "path", root, "hits", hits)
	}
}

// scanFile scans one file through DBS, after letting a busy machine catch up.
func (s *ScanScheduler) scanFile(ctx context.Context, path string) ([]*scanner.ScanResult, error) {
	s.gate.Wait(ctx)
	return s.dbsClient.ScanFile(ctx, path)
}

// Start runs the scan scheduler until ctx ends, then stops it.
func (s *ScanScheduler) Start(ctx context.Context) {
	log.Info("LMD-NG scan scheduler started")

	s.ctx = ctx
	s.cron.Start()

	<-ctx.Done()
	s.Stop()
}

// Stop stops the scheduler and waits for a running scan, which ends with the
// context given to Start. It is safe to call more than once.
func (s *ScanScheduler) Stop() {
	s.stopOnce.Do(func() {
		log.Info("Stopping LMD-NG scan scheduler")
		<-s.cron.Stop().Done()
	})
}
