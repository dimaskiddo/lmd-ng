package upgrade

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyFileHash_Match(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "test.dat")
	content := []byte("data")
	if err := os.WriteFile(f, content, 0o644); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(content))
	if err := verifyFileHash(f, hash); err != nil {
		t.Fatalf("expected nil, got: %v", err)
	}
}

func TestVerifyFileHash_Mismatch(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "test.dat")
	if err := os.WriteFile(f, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFileHash(f, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("expected error on mismatch")
	}
}
