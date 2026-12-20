package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaskiddo/lmd-ng/pkg/archive"
)

func TestHeadAtReadsAtMostTheDetectionWindow(t *testing.T) {
	long := bytes.Repeat([]byte("a"), archive.HeadSize*2)

	if got := HeadAt(bytes.NewReader(long)); len(got) != archive.HeadSize {
		t.Errorf("len = %d, want %d", len(got), archive.HeadSize)
	}

	if got := HeadAt(bytes.NewReader([]byte("PK"))); string(got) != "PK" {
		t.Errorf("a short file gives its own bytes, got %q", got)
	}
}

func TestHeadOfFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.zip")
	if err := os.WriteFile(path, []byte("PK\x03\x04rest"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := HeadOfFile(path); !bytes.HasPrefix(got, []byte("PK\x03\x04")) {
		t.Errorf("head = %q", got)
	}

	if got := HeadOfFile(filepath.Join(dir, "missing")); got != nil {
		t.Errorf("a missing file has no head, got %q", got)
	}

	if got := HeadOfFile(dir); got != nil {
		t.Errorf("a directory has no head, got %q", got)
	}
}
