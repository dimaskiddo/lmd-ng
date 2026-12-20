package util

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
)

// ErrUntrustedFile is returned when a root process finds a file that other
// users own or can write.
var ErrUntrustedFile = errors.New("file is not owned by root or can be written by others")

// ReadTrustedJSON decodes the JSON file at path into v, reading at most limit
// bytes. It opens regular files only, so a FIFO cannot hang the caller. A link
// that a non-root user made to a file they do not own is refused, and so is a
// file a root process should not believe (see Untrusted). A missing file
// returns an error that matches fs.ErrNotExist.
func ReadTrustedJSON(path string, limit int64, v any) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("failed to make %s absolute: %w", path, err)
	}

	resolved, err := ResolveChecked(abs)
	if err != nil {
		return err
	}

	f, info, err := OpenRegular(resolved)
	if err != nil {
		return err
	}
	defer f.Close()

	if Untrusted(info) {
		return fmt.Errorf("%w: %s", ErrUntrustedFile, path)
	}

	return decodeJSON(f, path, limit, v)
}

// ReadJSONFile is ReadTrustedJSON without the owner checks, for a file whose
// reader must not hang on a FIFO but needs no more trust than that.
func ReadJSONFile(path string, limit int64, v any) error {
	f, _, err := OpenRegular(path)
	if err != nil {
		return err
	}
	defer f.Close()

	return decodeJSON(f, path, limit, v)
}

func decodeJSON(r io.Reader, path string, limit int64, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}

	if int64(len(raw)) > limit {
		return fmt.Errorf("%s is larger than %d bytes", path, limit)
	}

	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", path, err)
	}

	return nil
}
