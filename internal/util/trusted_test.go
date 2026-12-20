package util

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadTrustedJSON(t *testing.T) {
	dir := t.TempDir()

	var v struct{ A int }

	if err := ReadTrustedJSON(filepath.Join(dir, "none.json"), 1024, &v); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: err = %v, want fs.ErrNotExist", err)
	}

	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"A":7}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ReadTrustedJSON(good, 1024, &v); err != nil || v.A != 7 {
		t.Errorf("good file: err = %v, A = %d, want 7", err, v.A)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"A":`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ReadTrustedJSON(bad, 1024, &v); err == nil {
		t.Error("damaged JSON must be an error")
	}

	if err := ReadTrustedJSON(dir, 1024, &v); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: err = %v, want ErrNotRegular", err)
	}
}

func TestReadTrustedJSONSaysWhenAFileIsTooLarge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(path, []byte(`{"A":1234567}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var v struct{ A int }

	err := ReadTrustedJSON(path, 5, &v)
	if err == nil || !strings.Contains(err.Error(), "larger than 5 bytes") {
		t.Errorf("err = %v, want one that names the size limit", err)
	}

	if err := ReadTrustedJSON(path, 13, &v); err != nil || v.A != 1234567 {
		t.Errorf("a file of exactly the limit: err = %v, A = %d", err, v.A)
	}
}

func TestReadJSONFileRefusesWhatIsNotARegularFile(t *testing.T) {
	var v struct{ A int }

	if err := ReadJSONFile(t.TempDir(), 1024, &v); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: err = %v, want ErrNotRegular", err)
	}

	if err := ReadJSONFile(filepath.Join(t.TempDir(), "none.json"), 1024, &v); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: err = %v, want fs.ErrNotExist", err)
	}
}
