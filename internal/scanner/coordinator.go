package scanner

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sync"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// ScanCoordinator orchestrates file system traversal and signature scanning.
type ScanCoordinator struct {
	cfg      *config.Config
	walker   *Walker
	engines  []SignatureEngine
	pipeline *Pipeline
	gate     SizeGate
}

// NewScanCoordinator creates a new ScanCoordinator.
func NewScanCoordinator(cfg *config.Config, walker *Walker, engines []SignatureEngine) *ScanCoordinator {
	pipeline := NewPipeline(cfg)

	if data, err := allowlist.Load(allowlist.Path(cfg)); err != nil {
		log.Warn("Could not load the allowlist, scanning without it", "error", err)
	} else {
		pipeline.SetAllowlist(data.Matcher())
	}

	return &ScanCoordinator{
		cfg:      cfg,
		walker:   walker,
		engines:  engines,
		pipeline: pipeline,
		gate:     NewSizeGate(cfg),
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
	file, info, resolved, err := util.OpenScanTarget(filePath, sc.cfg.Scanner.MaxSymlinkDepth)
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

	if !sc.gate.Allow(info.Size(), func() []byte { return HeadAt(file) }) {
		log.Debug("Skipping file due to max_filesize", "filepath", filePath, "size", info.Size(), "max_filesize", sc.gate.Max)
		return nil, nil
	}

	engines := sc.getEngines()

	fileResults, err := sc.pipeline.Scan(ctx, engines, file, filePath)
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
