package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/scanner/archive"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// archiveSep separates the path inside an archive from the signature's own
// detection ID: "archive:<path inside> :: <id>". It travels in DetectionID, so
// the wire protocol stays unchanged.
const archiveSep = " :: "

// ArchiveEntry splits a DetectionID made for a file inside an archive.
func ArchiveEntry(detectionID string) (entry, id string, ok bool) {
	rest, found := strings.CutPrefix(detectionID, "archive:")
	if !found {
		return "", detectionID, false
	}

	i := strings.LastIndex(rest, archiveSep)
	if i < 0 {
		return "", detectionID, false
	}

	return rest[:i], rest[i+len(archiveSep):], true
}

// ArchiveCounters counts archive handling since the pipeline started.
type ArchiveCounters struct {
	Scanned           int64 // archives opened
	PasswordProtected int64 // archives with files skipped for needing a password
	Partial           int64 // archives where a limit stopped the scan early
}

type archiveStats struct {
	scanned, passworded, partial atomic.Int64
}

// maxEntryLabel bounds an archive entry name carried in a result: a hostile
// name must not push the result frame past the protocol limit.
const maxEntryLabel = 512

func newArchiveLimits(cfg *config.Config) *archive.Limits {
	if !cfg.Scanner.Archive.Enabled {
		return nil
	}

	parsed, err := cfg.Scanner.Archive.Parsed()
	if err != nil {
		log.Warn("Archive scanning is off: invalid settings", "error", err)
		return nil
	}

	mem, err := cfg.Server.StreamBufferBytes()
	if err != nil {
		log.Warn("Archive scanning is off: invalid settings", "error", err)
		return nil
	}

	a := cfg.Scanner.Archive

	return &archive.Limits{
		MaxDepth:     a.MaxDepth,
		MaxEntries:   a.MaxEntries,
		MaxEntrySize: parsed.MaxEntrySize,
		MaxTotalSize: parsed.MaxTotalSize,
		MaxRatio:     a.MaxRatio,
		Timeout:      parsed.Timeout,
		MemoryLimit:  mem,
		TempDir:      filepath.Join(cfg.App.BasePath, "tmp"),
	}
}

func (p *Pipeline) archiveOn() bool { return p != nil && p.archive != nil }

// ArchiveCounters returns the archive counters; a nil Pipeline reports zeros.
func (p *Pipeline) ArchiveCounters() ArchiveCounters {
	if p == nil {
		return ArchiveCounters{}
	}

	return ArchiveCounters{p.stats.scanned.Load(), p.stats.passworded.Load(), p.stats.partial.Load()}
}

// scanArchive looks inside r when it is an archive. opened is false when r is
// not an archive (or could not be read as one), so the caller scans it as an
// ordinary file. A hash match in any file wins; a pattern match is returned
// only when nothing stronger was found.
func (p *Pipeline) scanArchive(ctx context.Context, engines []SignatureEngine, r io.ReadSeeker, filePath string, shared *sharedDigests) (results []*ScanResult, opened bool, err error) {
	ra, ok := r.(io.ReaderAt)
	if !ok {
		return nil, false, nil
	}

	size := streamSize(r)
	if size <= 0 {
		return nil, false, nil
	}

	if _, isArchive := archive.Detect(HeadAt(ra)); !isArchive {
		return nil, false, nil
	}

	var strong, weak []*ScanResult

	sess := archive.NewSession(*p.archive, size)

	walkErr := walkArchive(ctx, sess, ra, size, func(name string, c archive.Content, _ int64) bool {
		res := p.scanEntry(ctx, engines, c, filePath)
		if len(res) == 0 {
			return false
		}

		label := util.CleanLabel(name, maxEntryLabel)
		tagged := make([]*ScanResult, len(res))

		for i, r := range res {
			tagged[i] = &ScanResult{
				SignatureName: r.SignatureName,
				SignatureType: r.SignatureType,
				FilePath:      filePath,
				DetectionID:   "archive:" + label + archiveSep + r.DetectionID,
			}
		}

		if HeuristicOnly(tagged) {
			if weak == nil {
				weak = tagged
			}

			return false
		}

		strong = tagged

		return true
	})

	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}

	if walkErr != nil && strong == nil && weak == nil {
		if errors.Is(walkErr, archive.ErrCorrupt) {
			log.Debug("Archive could not be read, scanning it as a plain file", "filepath", filePath, "error", walkErr)
		} else {
			log.Warn("Archive could not be scanned, scanning it as a plain file", "filepath", filePath, "error", walkErr)
		}

		return nil, false, nil
	}

	p.stats.scanned.Add(1)

	if st := sess.Stats; st.Encrypted > 0 {
		p.stats.passworded.Add(1)

		log.Debug("Password-protected content in archive skipped", "filepath", filePath, "skipped", st.Encrypted, "scanned", st.Entries)
	}

	if st := sess.Stats; st.Partial || walkErr != nil {
		p.stats.partial.Add(1)

		log.Warn("Archive only partly scanned", "filepath", filePath, "limit", st.Reason, "error", walkErr, "scanned", st.Entries, "skipped", st.Skipped)
	}

	if strong != nil {
		return strong, true, nil
	}

	if weak != nil && p.packageFile(ctx, filePath, r, shared) {
		log.Debug("Pattern match ignored, archive is unchanged from its system package", "filepath", filePath)
		return nil, true, nil
	}

	return weak, true, nil
}

// walkArchive turns a decoder panic on hostile input into a corrupt-archive error.
func walkArchive(ctx context.Context, sess *archive.Session, ra io.ReaderAt, size int64, visit archive.Visitor) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Error("Archive decoder panicked", "panic", r, "stack", string(debug.Stack()))
			err = fmt.Errorf("%w: decoder panic: %v", archive.ErrCorrupt, r)
		}
	}()

	return sess.Walk(ctx, ra, size, visit)
}

// scanEntry runs the allowlist, hash, then pattern, signatures on one file from
// an archive.
func (p *Pipeline) scanEntry(ctx context.Context, engines []SignatureEngine, c archive.Content, filePath string) []*ScanResult {
	res, _, allowed, err := p.hashPass(ctx, engines, c, filePath, newSharedDigests(engines))
	if err != nil {
		log.Debug("File inside archive could not be scanned", "filepath", filePath, "error", err)
		return nil
	}

	if allowed {
		return nil
	}

	if len(res) > 0 {
		return res
	}

	res, _, err = p.heuristicPass(ctx, engines, c, filePath, nil)
	if err != nil {
		log.Debug("File inside archive could not be scanned", "filepath", filePath, "error", err)
		return nil
	}

	return res
}
