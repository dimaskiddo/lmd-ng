package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// sharedDigests hashes a stream at most once for every digestEngine.
type sharedDigests struct {
	d  fileDigests
	ok bool
}

func (c *sharedDigests) scan(ctx context.Context, engine SignatureEngine, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	de, ok := engine.(digestEngine)
	if !ok {
		return engine.Scan(ctx, r, filePath)
	}

	if !c.ok {
		d, err := computeDigests(ctx, r)
		if err != nil {
			return nil, err
		}

		c.d, c.ok = d, true
	}

	return de.scanDigests(ctx, r, filePath, c.d)
}

// ScanDataWithEngines runs the engines against a seekable reader: hash-based
// Scan first, then heuristic ScanHeuristics, short-circuiting on first match.
func ScanDataWithEngines(ctx context.Context, engines []SignatureEngine, r io.ReadSeeker, filePath string) ([]*ScanResult, error) {
	var scanErrors []error
	var shared sharedDigests
	for _, engine := range engines {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()

		default:
		}

		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("failed to seek reader to start for engine %s: %w", engine.Name(), err)
		}

		res, err := shared.scan(ctx, engine, r, filePath)
		if err != nil {
			log.Error("Signature engine scan failed", "engine", engine.Name(), "filepath", filePath, "error", err)
			scanErrors = append(scanErrors, fmt.Errorf("%s: %w", engine.Name(), err))
			continue
		}

		if len(res) > 0 {
			return res, nil
		}
	}

	for _, engine := range engines {
		hs, ok := engine.(HeuristicScanner)
		if !ok {
			continue
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()

		default:
		}

		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("failed to seek reader for heuristic scan %s: %w", engine.Name(), err)
		}

		res, err := hs.ScanHeuristics(ctx, r, filePath)
		if err != nil {
			log.Error("Heuristic scan failed", "engine", engine.Name(), "filepath", filePath, "error", err)
			scanErrors = append(scanErrors, fmt.Errorf("%s ScanHeuristics: %w", engine.Name(), err))
			continue
		}

		if len(res) > 0 {
			return res, nil
		}
	}

	if len(scanErrors) > 0 {
		return nil, fmt.Errorf("all engines failed: %w", errors.Join(scanErrors...))
	}

	return nil, nil
}

// ScanCoordinator orchestrates file system traversal and signature scanning.
type ScanCoordinator struct {
	cfg     *config.Config
	walker  *Walker
	engines []SignatureEngine
}

// NewScanCoordinator creates a new ScanCoordinator.
func NewScanCoordinator(cfg *config.Config, walker *Walker, engines []SignatureEngine) *ScanCoordinator {
	return &ScanCoordinator{
		cfg:     cfg,
		walker:  walker,
		engines: engines,
	}
}

// getEngines returns the engine list. Engines are immutable after construction.
func (sc *ScanCoordinator) getEngines() []SignatureEngine {
	return sc.engines
}

// StartScan scans every file under rootPath with the local engines and returns
// all detections. onDetect, when set, is called for each file with detections.
func (sc *ScanCoordinator) StartScan(ctx context.Context, rootPath string,
	onDetect func(ctx context.Context, path string, results []*ScanResult)) ([]*ScanResult, error) {

	log.Info("Starting scan", "path", rootPath)

	workers := sc.cfg.Scanner.CPULimit
	if workers < 1 {
		workers = runtime.NumCPU()
	}

	var mu sync.Mutex
	var all []*ScanResult

	_, err := ScanTree(ctx, sc.walker, rootPath, workers*2, sc.ScanFile,
		func(ctx context.Context, path string, results []*ScanResult) {
			mu.Lock()
			all = append(all, results...)
			mu.Unlock()

			if onDetect != nil {
				onDetect(ctx, path, results)
			}
		})
	if err != nil {
		return nil, fmt.Errorf("scan coordinator stopped with error: %w", err)
	}

	log.Info("Scan finished", "path", rootPath, "total_hits", len(all))
	return all, nil
}

// ScanFile passes a file's contents to all signature engines.
func (sc *ScanCoordinator) ScanFile(ctx context.Context, filePath string) ([]*ScanResult, error) {
	file, _, resolved, err := util.OpenScanTarget(filePath, sc.cfg.Scanner.MaxSymlinkDepth)
	if err != nil {
		if os.IsPermission(err) {
			log.Warn("Permission denied to open file", "filepath", filePath, "error", err)
			return nil, nil
		}

		if util.IsSkippable(err) {
			log.Debug("Skipping file", "filepath", filePath, "error", err)
			return nil, nil
		}

		return nil, fmt.Errorf("failed to open file %s for scanning: %w", filePath, err)
	}
	defer file.Close()

	filePath = resolved

	engines := sc.getEngines()

	fileResults, err := ScanDataWithEngines(ctx, engines, file, filePath)
	if err != nil {
		return nil, fmt.Errorf("engine scan failed for %s: %w", filePath, err)
	}

	if len(fileResults) > 0 {
		for _, r := range fileResults {
			log.Info("MALWARE DETECTED (LOCAL)",
				"file", r.FilePath,
				"signature", r.SignatureName,
				"type", r.SignatureType,
				"detection_id", r.DetectionID)
		}
	}

	return fileResults, nil
}
