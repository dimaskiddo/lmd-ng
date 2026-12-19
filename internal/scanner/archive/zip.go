package archive

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"strings"
)

// zipFlagEncrypted is general-purpose bit 0: the entry is encrypted. AES
// entries (method 99) set it too.
const zipFlagEncrypted = 0x1

func (s *Session) walkZip(ctx context.Context, r io.ReaderAt, size int64, depth int, prefix string, visit Visitor) (bool, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}

	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return false, err
		}

		// Only the name decides: the mode bits are the author's to set, and PHP's
		// ZipArchive and Python's zipfile write a "directory" or "symlink"
		// entry with data as an ordinary file.
		if strings.HasSuffix(f.Name, "/") {
			continue
		}

		if f.Flags&zipFlagEncrypted != 0 {
			s.Stats.Encrypted++
			continue
		}

		rc, err := f.Open()
		if err != nil {
			s.Stats.Skipped++ // unsupported compression method
			continue
		}

		stop, err := s.emit(ctx, depth, prefix, f.Name, rc, false, visit)
		rc.Close()

		if halts(ctx, stop, err) {
			return stop, err
		}
	}

	return false, nil
}
