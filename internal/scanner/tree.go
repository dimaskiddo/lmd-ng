package scanner

import (
	"context"
	"os"
	"runtime/debug"
	"sync/atomic"

	"golang.org/x/sync/errgroup"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// FileScanFunc scans one file and returns its detections.
type FileScanFunc func(ctx context.Context, path string) ([]*ScanResult, error)

// ScanTree walks root and scans files concurrently, at most limit at a time.
// A file that fails to scan, or panics, is logged and skipped; only walk
// failures and cancellation abort. onDetect, when set, is called concurrently
// for each file with detections. It returns the number of detections.
func ScanTree(ctx context.Context, w *Walker, root string, limit int, scan FileScanFunc,
	onDetect func(ctx context.Context, path string, results []*ScanResult)) (int64, error) {

	if limit < 1 {
		limit = 1
	}

	var hits atomic.Int64

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(limit)

	walkErr := w.Walk(gctx, root, func(path string, _ os.FileInfo) error {
		if err := gctx.Err(); err != nil {
			return err
		}

		// Go blocks while limit workers are busy, which paces the walk.
		g.Go(func() error {
			defer func() {
				if r := recover(); r != nil {
					log.Error("Scan goroutine panicked", "file", path, "panic", r, "stack", string(debug.Stack()))
				}
			}()

			results, err := scan(gctx, path)
			if err != nil {
				if gctx.Err() == nil {
					log.Error("Failed to scan file", "filepath", path, "error", err)
				}
				return nil
			}

			if len(results) == 0 {
				return nil
			}

			hits.Add(int64(len(results)))
			if onDetect != nil {
				onDetect(gctx, path, results)
			}

			return nil
		})

		return nil
	})

	// Workers never return errors, so Wait only drains them.
	g.Wait()

	if walkErr != nil {
		return hits.Load(), walkErr
	}

	return hits.Load(), ctx.Err()
}
