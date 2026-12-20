package archive

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/bodgit/sevenzip"
)

// encrypted7z reports whether err means a 7z needs a password.
func encrypted7z(err error) bool {
	var re *sevenzip.ReadError

	return errors.As(err, &re) && re.Encrypted
}

func (s *Session) walk7z(ctx context.Context, r io.ReaderAt, size int64, depth int, prefix string, visit Visitor) (bool, error) {
	sr, err := sevenzip.NewReader(r, size)
	if err != nil {
		if errors.Is(err, errDictionaryTooLarge) {
			return false, &limitError{"7z dictionary too large"}
		}

		// An encrypted header hides even the file names.
		if encrypted7z(err) {
			s.Stats.Encrypted++
			return false, nil
		}

		return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}

	for _, f := range sr.File {
		if err := ctx.Err(); err != nil {
			return false, err
		}

		// A link flag is the author's to set, and an extractor may write the
		// entry as a plain file, so only a directory is passed over.
		if f.FileInfo().IsDir() {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			if errors.Is(err, errDictionaryTooLarge) {
				return false, &limitError{"7z dictionary too large"}
			}

			s.countUnreadable(err)

			continue
		}

		// Reading one byte surfaces a missing password before any limit is charged.
		br := bufio.NewReader(rc)
		if _, err := br.Peek(1); err != nil && !errors.Is(err, io.EOF) {
			rc.Close()
			s.countUnreadable(err)

			continue
		}

		stop, err := s.emit(ctx, depth, prefix, f.Name, br, false, visit)
		if !halts(ctx, stop, err) {
			err = s.drain(ctx, br)
		}

		rc.Close()

		if halts(ctx, stop, err) {
			return stop, err
		}
	}

	return false, nil
}

func (s *Session) countUnreadable(err error) {
	if encrypted7z(err) {
		s.Stats.Encrypted++
		return
	}

	s.Stats.Skipped++
}
