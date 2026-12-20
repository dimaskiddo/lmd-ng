package scanner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// evilOnly is safe to share between the workers of one scan.
type evilOnly struct{}

func (evilOnly) Name() string { return "evil-only" }

func (evilOnly) Scan(_ context.Context, r io.ReadSeeker, path string) ([]*ScanResult, error) {
	data, _ := io.ReadAll(r)
	if bytes.Contains(data, []byte("EVIL")) {
		return []*ScanResult{{SignatureName: "Known.Bad", SignatureType: "MD5", FilePath: path, DetectionID: "md5.abc"}}, nil
	}

	return nil, nil
}

func startScanFixture(t *testing.T, cfg *config.Config) (*ScanCoordinator, string) {
	t.Helper()

	cfg.App.BasePath = t.TempDir()

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	for name, body := range map[string]string{
		"clean.txt":      "fine",
		"bad1.bin":       "EVIL one",
		"sub/bad2.bin":   "EVIL two",
		"sub/deep/c.txt": "also fine",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return NewScanCoordinator(cfg, w, []SignatureEngine{evilOnly{}}), root
}

func TestStartScanReportsEveryDetectionOncePerFile(t *testing.T) {
	for _, cpu := range []int{0, 1} {
		cfg := &config.Config{}
		cfg.Scanner.CPULimit = cpu
		sc, root := startScanFixture(t, cfg)

		var mu sync.Mutex
		calls := map[string]int{}

		results, err := sc.StartScan(context.Background(), root, func(_ context.Context, path string, r []*ScanResult) {
			mu.Lock()
			calls[filepath.Base(path)] += len(r)
			mu.Unlock()
		})
		if err != nil {
			t.Fatal(err)
		}

		if len(results) != 2 || len(calls) != 2 || calls["bad1.bin"] != 1 || calls["bad2.bin"] != 1 {
			t.Errorf("cpu_limit=%d: results %d, callbacks %v", cpu, len(results), calls)
		}
	}
}

func TestStartScanWithoutCallbackAndCleanTree(t *testing.T) {
	sc, root := startScanFixture(t, &config.Config{})

	if results, err := sc.StartScan(context.Background(), root, nil); err != nil || len(results) != 2 {
		t.Fatalf("results %d err %v", len(results), err)
	}

	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "a.txt"), []byte("fine"), 0o644)

	if results, err := sc.StartScan(context.Background(), clean, nil); err != nil || len(results) != 0 {
		t.Fatalf("a clean tree gave results %d err %v", len(results), err)
	}
}

func TestStartScanOfASingleFileAndAMissingPath(t *testing.T) {
	sc, root := startScanFixture(t, &config.Config{})

	if results, err := sc.StartScan(context.Background(), filepath.Join(root, "bad1.bin"), nil); err != nil || len(results) != 1 {
		t.Fatalf("single file: %d %v", len(results), err)
	}

	if results, err := sc.StartScan(context.Background(), filepath.Join(root, "gone"), nil); err != nil || len(results) != 0 {
		t.Fatalf("a missing path is a warning, not a failure: %d %v", len(results), err)
	}
}

func TestStartScanStopsOnACancelledContext(t *testing.T) {
	sc, root := startScanFixture(t, &config.Config{})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results, err := sc.StartScan(ctx, root, nil)
	if !errors.Is(err, context.Canceled) || results != nil {
		t.Fatalf("results %v err %v, want nil and context.Canceled", results, err)
	}
}

func TestScanFileSkipsWhatCannotBeRead(t *testing.T) {
	sc, root := startScanFixture(t, &config.Config{})

	if res, err := sc.ScanFile(context.Background(), filepath.Join(root, "missing")); err != nil || res != nil {
		t.Errorf("missing file: %v %v", res, err)
	}

	if os.Getuid() != 0 {
		locked := filepath.Join(root, "locked.bin")
		os.WriteFile(locked, []byte("EVIL"), 0o000)

		if res, err := sc.ScanFile(context.Background(), locked); err != nil || res != nil {
			t.Errorf("unreadable file must be skipped, not fail the scan: %v %v", res, err)
		}
	}

	if res, err := sc.ScanFile(context.Background(), root); err != nil || res != nil {
		t.Errorf("a directory is not a scan target: %v %v", res, err)
	}
}
