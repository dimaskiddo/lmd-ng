package dbs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestCleanOrphanTempFiles(t *testing.T) {
	// Setup: create a temp base path with leftover lmd-scan-* files
	baseDir := t.TempDir()
	tmpDir := filepath.Join(baseDir, "tmp")
	os.MkdirAll(tmpDir, 0o700)

	// Create orphan files
	orphans := []string{"lmd-scan-12345", "lmd-scan-abcde", "lmd-scan-99999"}
	for _, name := range orphans {
		os.WriteFile(filepath.Join(tmpDir, name), []byte("orphan"), 0o600)
	}

	// Create a non-orphan file (should NOT be deleted)
	os.WriteFile(filepath.Join(tmpDir, "legitimate.dat"), []byte("data"), 0o600)

	cfg := &config.Config{}
	cfg.App.BasePath = baseDir

	s := &Server{cfg: cfg}
	s.cleanOrphanTempFiles()

	// Verify orphans removed
	entries, _ := os.ReadDir(tmpDir)
	for _, entry := range entries {
		if entry.Name() == "legitimate.dat" {
			continue
		}
		t.Errorf("expected orphan %s to be removed, but it still exists", entry.Name())
	}
}

func TestCleanOrphanTempFiles_NoTmpDir(t *testing.T) {
	// Should not panic when tmp directory doesn't exist
	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()

	s := &Server{cfg: cfg}
	s.cleanOrphanTempFiles() // no error expected
}
