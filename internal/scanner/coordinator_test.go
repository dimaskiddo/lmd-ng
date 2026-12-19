package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func coordinatorFor(t *testing.T, cfg *config.Config) *ScanCoordinator {
	t.Helper()

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return NewScanCoordinator(cfg, w, []SignatureEngine{&markerEngine{}})
}

func TestLocalScanHonoursTheAllowlist(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()

	dir := t.TempDir()
	approved := filepath.Join(dir, "approved.bin")
	other := filepath.Join(dir, "other.bin")
	os.WriteFile(approved, []byte("EVIL but approved"), 0o644)
	os.WriteFile(other, []byte("EVIL and not approved"), 0o644)

	list := &allowlist.Data{}
	if _, err := list.AddFile(approved); err != nil {
		t.Fatal(err)
	}

	if err := list.Save(allowlist.Path(cfg)); err != nil {
		t.Fatal(err)
	}

	sc := coordinatorFor(t, cfg)

	if res, err := sc.ScanFile(context.Background(), approved); err != nil || len(res) != 0 {
		t.Errorf("allowlisted file reported by the local scan: %v %v", res, err)
	}

	if res, err := sc.ScanFile(context.Background(), other); err != nil || len(res) != 1 {
		t.Errorf("other file must still be reported: %v %v", res, err)
	}
}

func TestLocalScanAppliesTheExactSizeGate(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()
	cfg.Scanner.MaxFilesize = "1K"

	big := filepath.Join(t.TempDir(), "big.bin")
	os.WriteFile(big, []byte("EVIL"+strings.Repeat("x", 4096)), 0o644)

	if res, err := coordinatorFor(t, cfg).ScanFile(context.Background(), big); err != nil || res != nil {
		t.Errorf("a file over max_filesize was scanned: %v %v", res, err)
	}
}
