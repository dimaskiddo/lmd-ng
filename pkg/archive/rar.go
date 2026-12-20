package archive

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/nwaples/rardecode/v2"
)

func (s *Session) walkRar(ctx context.Context, r io.ReaderAt, size int64, depth int, prefix string, visit Visitor) (bool, error) {
	rr, err := rardecode.NewReader(io.NewSectionReader(r, 0, size), rardecode.MaxDictionarySize(decoderDictionaryLimit))
	if err != nil {
		if errors.Is(err, rardecode.ErrArchiveEncrypted) {
			s.Stats.Encrypted++
			return false, nil
		}

		return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}

	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}

		h, err := rr.Next()
		if errors.Is(err, io.EOF) {
			return false, nil
		}

		if err != nil {
			if errors.Is(err, rardecode.ErrArchiveEncrypted) || errors.Is(err, rardecode.ErrArchivedFileEncrypted) {
				s.Stats.Encrypted++
				return false, nil
			}

			if errors.Is(err, rardecode.ErrDictionaryTooLarge) {
				return false, &limitError{"decoder dictionary too large"}
			}

			if isLimit(err) {
				return false, err
			}

			return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}

		// As with 7z, a link flag does not take an entry out of the scan.
		if h.IsDir {
			continue
		}

		if h.Encrypted || h.HeaderEncrypted {
			s.Stats.Encrypted++
			continue
		}

		stop, err := s.emit(ctx, depth, prefix, h.Name, rr, false, visit)
		if !halts(ctx, stop, err) && h.Solid {
			err = s.drain(ctx, rr)
		}

		if halts(ctx, stop, err) {
			return stop, err
		}
	}
}
