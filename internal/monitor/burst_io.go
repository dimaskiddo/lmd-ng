package monitor

import (
	"errors"
	"io"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// readHead returns the first bytes and the size of a regular file.
func readHead(path string) ([]byte, int64, error) {
	f, info, err := util.OpenRegular(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	buf := make([]byte, sampleBytes)

	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}

	return buf[:n], info.Size(), nil
}
