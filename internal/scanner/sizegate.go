package scanner

import (
	"io"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/scanner/archive"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// SizeGate decides which files are too big to scan. Files over max_filesize
// are skipped, except archives up to the archive size limit: a malicious
// archive is usually bigger than a malicious script.
type SizeGate struct {
	Max        int64 // max_filesize; 0 means unlimited
	ArchiveMax int64 // 0 when archive scanning is off
}

// NewSizeGate reads the limits from cfg. Unparsable sizes are rejected when
// the config loads, so a bad one here means no limit.
func NewSizeGate(cfg *config.Config) SizeGate {
	var g SizeGate

	if v, err := util.ParseSizeString(cfg.Scanner.MaxFilesize); err == nil && v > 0 {
		g.Max = v
	}

	if cfg.Scanner.Archive.Enabled {
		if p, err := cfg.Scanner.Archive.Parsed(); err == nil {
			g.ArchiveMax = p.MaxArchiveSize
		}
	}

	return g
}

// Ceiling is the largest size any file may have, for checks that cannot look
// at the content. 0 means unlimited.
func (g SizeGate) Ceiling() int64 {
	if g.Max <= 0 {
		return 0
	}

	return max(g.Max, g.ArchiveMax)
}

// Allow reports whether a file of this size may be scanned. head is only
// called for a file between the two limits, to see whether it is an archive.
func (g SizeGate) Allow(size int64, head func() []byte) bool {
	if g.Max <= 0 || size <= g.Max {
		return true
	}

	if g.ArchiveMax <= 0 || size > g.ArchiveMax {
		return false
	}

	_, isArchive := archive.Detect(head())

	return isArchive
}

// HeadAt reads the leading bytes of r for format detection.
func HeadAt(r io.ReaderAt) []byte {
	head := make([]byte, archive.HeadSize)
	n, _ := r.ReadAt(head, 0)

	return head[:n]
}

// HeadOfFile reads the leading bytes of the regular file at path.
func HeadOfFile(path string) []byte {
	f, _, err := util.OpenRegular(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	return HeadAt(f)
}
