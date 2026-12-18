package rtp

import (
	"context"
	"fmt"
	"os"
	"sync"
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
	recentScans   sync.Map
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
	}

	mon, err := monitor.NewMonitor(cfg, rtp.scanAndAct, n)
	if err != nil {
		return nil, fmt.Errorf("failed to create monitor: %w", err)
	}

	rtp.monitor = mon

	return rtp, nil
}

// Start begins the Real-Time Protector. It first waits for the DBS server to
// become available, then starts the file system monitor.
func (r *RTP) Start(ctx context.Context) error {
	if err := r.dbsClient.WaitForServer(ctx); err != nil {
		return fmt.Errorf("failed waiting for DBS server: %w", err)
	}

	log.Info("LMD-NG Real-Time Protector started")

	go r.cleanupRecentScans(ctx)

	return r.monitor.Start(ctx)
}

// cleanupRecentScans runs a periodic background task to remove old entries from
// the recentScans map, preventing it from growing indefinitely.
func (r *RTP) cleanupRecentScans(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case <-ticker.C:
			now := time.Now()
			r.recentScans.Range(func(key, value interface{}) bool {
				lastScanTime := value.(time.Time)
				if now.Sub(lastScanTime) > 5*time.Second {
					r.recentScans.Delete(key)
				}

				return true
			})
		}
	}
}

// Stop stops the Real-Time Protector.
func (r *RTP) Stop() error {
	log.Info("LMD-NG Real-Time Protector stopping")
	return r.monitor.Stop()
}

// scanAndAct implements the monitor.ScanFunc interface. Called for each event.
func (r *RTP) scanAndAct(ctx context.Context, filePath string) ([]*scanner.ScanResult, bool) {
	// Atomic check-and-set: concurrent events for one file must not both scan it.
	now := time.Now()
	for {
		prev, loaded := r.recentScans.LoadOrStore(filePath, now)
		if !loaded {
			break
		}

		if now.Sub(prev.(time.Time)) < 500*time.Millisecond {
			log.Debug("Skipping scan, file was scanned very recently", "file", filePath)
			return nil, false
		}

		if r.recentScans.CompareAndSwap(filePath, prev, now) {
			break
		}
	}

	info, err := os.Lstat(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Debug("File no longer exists, skipping real-time scan", "file", filePath)
		} else {
			log.Warn("Failed to stat file for real-time scan", "file", filePath, "error", err)
		}

		return nil, false
	}

	var results []*scanner.ScanResult
	filterErr := r.walker.ApplyFilters(ctx, filePath, info, func(path string, info os.FileInfo) error {
		res, scanErr := r.dbsClient.ScanFile(ctx, path)
		results = res
		return scanErr
	})

	if filterErr != nil {
		log.Warn("Failed to scan file via DBS (skipping)", "filepath", filePath, "error", filterErr)
		return nil, false
	}

	if len(results) == 0 {
		return nil, false
	}

	// The monitor sends the notification, so none is passed here.
	return results, scanner.Respond(ctx, r.cfg, r.quarantineMgr, nil, filePath, results)
}
