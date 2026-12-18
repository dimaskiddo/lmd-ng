package util

import (
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestChecksumFor(t *testing.T) {
	data := "ABC123  a.zip\ndef789  b.zip\n"

	if got, ok := ChecksumFor(data, "a.zip"); !ok || got != "abc123" {
		t.Errorf("a.zip = %q, %v; want lowercased abc123", got, ok)
	}
	if _, ok := ChecksumFor(data, "c.zip"); ok {
		t.Error("unlisted file must not be found")
	}
}

func TestFileDigest(t *testing.T) {
	content := []byte("signature pack bytes")
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := FileDigest(path, 64); err != nil || got != fmt.Sprintf("%x", sha256.Sum256(content)) {
		t.Errorf("sha256 = %q, %v", got, err)
	}
	if got, err := FileDigest(path, 32); err != nil || got != fmt.Sprintf("%x", md5.Sum(content)) {
		t.Errorf("md5 = %q, %v", got, err)
	}
	if _, err := FileDigest(path, 17); err == nil {
		t.Error("expected error for unsupported digest length")
	}
	if _, err := FileDigest(filepath.Join(t.TempDir(), "missing"), 64); err == nil {
		t.Error("expected error for missing file")
	}
}
