package rtp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/monitor"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

// RTP (Real-Time Protector) is the file system monitoring client that watches
// for file changes and streams modified files to the DBS server for signature
// matching. It handles quarantine locally after receiving match results.
type RTP struct {
	cfg           *config.Config
	dbsClient     *dbs.Client
	monitor       *monitor.Monitor
	quarantineMgr quarantine.Manager
	walker        *scanner.Walker
	detections    atomic.Int64
	wg            sync.WaitGroup // the state publisher and the pause watcher

	// pausedUntil is the unix-nano end of a pause, 0 when scanning is on.
	pausedUntil atomic.Int64

	scans atomic.Int64  // files scanned, which leaves out the ones skipped while paused
	poke  chan struct{} // asks the state publisher to write now

	// recheck asks the monitor for the files that changed while it was not looking.
	recheck func(ctx context.Context, since time.Time)
}

// NewRTP creates a new Real-Time Protector client. It establishes a DBS client
// connection configuration and sets up the file system monitor with a scan
// callback that streams files to DBS for matching.
func NewRTP(cfg *config.Config, n notifier.Notifier) (*RTP, error) {
	dbsClient, err := dbs.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create DBS client: %w", err)
	}

	walker, err := scanner.NewWalker(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create walker for RTP: %w", err)
	}

	qMgr := quarantine.NewQuarantineManager(&cfg.Quarantine)

	rtp := &RTP{
		cfg:           cfg,
		dbsClient:     dbsClient,
		quarantineMgr: qMgr,
		walker:        walker,
		poke:          make(chan struct{}, 1),
	}

	mon, err := monitor.NewMonitor(cfg, rtp.scanAndAct, n)
	if err != nil {
		return nil, fmt.Errorf("failed to create monitor: %w", err)
	}

	rtp.monitor = mon
	rtp.recheck = mon.Recheck

	return rtp, nil
}

// Start begins the Real-Time Protector. It first waits for the DBS server to
// become available, then starts the file system monitor.
func (r *RTP) Start(ctx context.Context) error {
	if err := r.dbsClient.WaitForServer(ctx); err != nil {
		return fmt.Errorf("failed waiting for DBS server: %w", err)
	}

	log.Info("LMD-NG Real-Time Protector started")

	r.dropLeftoverPause()

	if err := ensureRunDir(r.cfg); err != nil {
		log.Warn("Cannot secure the folder of the pause request", "error", err)
	}

	r.wg.Add(2)

	go func() {
		defer r.wg.Done()
		r.publishState(ctx)
	}()

	go func() {
		defer r.wg.Done()
		r.watchPause(ctx)
	}()

	return r.monitor.Start(ctx)
}

// Stop stops the Real-Time Protector.
func (r *RTP) Stop() error {
	log.Info("LMD-NG Real-Time Protector stopping")

	err := r.monitor.Stop()

	r.wg.Wait()
	r.dbsClient.Close()

	return err
}

// scanAndAct scans one settled file through DBS and quarantines a detection.
func (r *RTP) scanAndAct(ctx context.Context, filePath string) ([]*scanner.ScanResult, scanner.Action) {
	if r.paused(time.Now()) {
		log.Debug("Real-time protection is paused, not scanning", "file", filePath)
		return nil, scanner.ActionNone
	}

	r.scans.Add(1)

	info, err := os.Lstat(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Debug("File no longer exists, skipping real-time scan", "file", filePath)
		} else {
			log.Warn("Failed to stat file for real-time scan", "file", filePath, "error", err)
		}

		return nil, scanner.ActionNone
	}

	var results []*scanner.ScanResult
	filterErr := r.walker.ApplyFilters(ctx, filePath, info, func(path string, info os.FileInfo) error {
		if path != filePath && !r.monitor.InScope(path) {
			log.Debug("Symlink target is outside the monitored folders, skipping", "link", filePath, "target", path)
			return nil
		}

		res, scanErr := r.dbsClient.ScanFile(ctx, path)
		results = res
		return scanErr
	})

	if filterErr != nil {
		log.Warn("Failed to scan file via DBS (skipping)", "filepath", filePath, "error", filterErr)

		// The event is spent, so without this the file stays unscanned until it
		// changes again.
		if errors.Is(filterErr, dbs.ErrServerUnavailable) {
			r.monitor.Recheck(ctx, info.ModTime())
		}

		return nil, scanner.ActionNone
	}

	if len(results) == 0 {
		return nil, scanner.ActionNone
	}

	r.detections.Add(1)

	// The monitor sends the notification, so none is passed here.
	return results, scanner.Respond(ctx, r.cfg, r.quarantineMgr, nil, filePath, results, r.dbsClient.ScanFile)
}
