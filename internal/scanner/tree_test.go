package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
)

func newTree(t *testing.T, names ...string) (*Walker, string) {
	t.Helper()

	root := t.TempDir()
	for _, n := range names {
		p := filepath.Join(root, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	w, err := NewWalker(&config.Config{})
	if err != nil {
		t.Fatal(err)
	}

	return w, root
}

func TestScanTreeCountsDetectionsAndSurvivesErrors(t *testing.T) {
	w, root := newTree(t, "a.php", "bad1.php", "sub/bad2.php", "err.php", "panic.php")

	scan := func(ctx context.Context, path string) ([]*ScanResult, error) {
		switch name := filepath.Base(path); {
		case strings.HasPrefix(name, "bad"):
			return []*ScanResult{{SignatureName: "Sig", FilePath: path}}, nil
		case name == "err.php":
			return nil, errors.New("boom")
		case name == "panic.php":
			panic("scanner bug")
		}
		return nil, nil
	}

	var mu sync.Mutex
	detected := map[string]bool{}

	hits, err := ScanTree(context.Background(), w, root, 4, scan, func(ctx context.Context, path string, r []*ScanResult) {
		mu.Lock()
		detected[filepath.Base(path)] = true
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}

	if hits != 2 || !detected["bad1.php"] || !detected["bad2.php"] {
		t.Fatalf("hits=%d detected=%v", hits, detected)
	}
}

func TestScanTreeHonorsCancellation(t *testing.T) {
	w, root := newTree(t, "a", "b", "c")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := ScanTree(ctx, w, root, 1, func(context.Context, string) ([]*ScanResult, error) { return nil, nil }, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

type fakeQuarantine struct {
	quarantine.Manager
	err   error
	paths []string
}

func (f *fakeQuarantine) Quarantine(_ context.Context, path, _, _ string) (string, error) {
	f.paths = append(f.paths, path)
	return "", f.err
}

type recordNotifier struct{ got []notifier.Detection }

func (r *recordNotifier) SendDetection(_ context.Context, d notifier.Detection) error {
	r.got = append(r.got, d)
	return nil
}

func TestRespond(t *testing.T) {
	results := []*ScanResult{{SignatureName: "Sig.A", SignatureType: "MD5"}}

	t.Run("quarantine disabled still notifies", func(t *testing.T) {
		cfg := &config.Config{}
		fq, rn := &fakeQuarantine{}, &recordNotifier{}

		if Respond(context.Background(), cfg, fq, rn, "/x", results, nil) != ActionNone {
			t.Error("must report not quarantined")
		}
		if len(fq.paths) != 0 || len(rn.got) != 1 || rn.got[0].Quarantined {
			t.Errorf("quarantine=%v notified=%+v", fq.paths, rn.got)
		}
	})

	t.Run("quarantined", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Quarantine.Enabled = true
		fq, rn := &fakeQuarantine{}, &recordNotifier{}

		if Respond(context.Background(), cfg, fq, rn, "/x", results, nil) != ActionQuarantined {
			t.Error("must report quarantined")
		}
		if len(rn.got) != 1 || !rn.got[0].Quarantined || rn.got[0].Signature != "Sig.A" {
			t.Errorf("notified=%+v", rn.got)
		}
	})

	t.Run("quarantine failure still notifies unquarantined", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Quarantine.Enabled = true
		fq, rn := &fakeQuarantine{err: errors.New("disk full")}, &recordNotifier{}

		if Respond(context.Background(), cfg, fq, rn, "/x", results, nil) != ActionNone {
			t.Error("must report not quarantined")
		}
		if len(rn.got) != 1 || rn.got[0].Quarantined {
			t.Errorf("notified=%+v", rn.got)
		}
	})

	t.Run("pattern-only match is reported but the file is left alone", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Quarantine.Enabled = true
		cfg.Scanner.HeuristicAction = "alert"
		fq, rn := &fakeQuarantine{}, &recordNotifier{}

		heuristic := []*ScanResult{{SignatureName: "php.shell", SignatureType: "HEX"}, {SignatureName: "Win.X", SignatureType: "ClamAV-NDB"}}
		if Respond(context.Background(), cfg, fq, rn, "/x", heuristic, nil) != ActionNone {
			t.Error("a heuristic-only match must not be quarantined")
		}
		if len(fq.paths) != 0 || len(rn.got) != 1 || !rn.got[0].Heuristic || rn.got[0].Quarantined {
			t.Errorf("quarantine=%v notified=%+v", fq.paths, rn.got)
		}
	})

	t.Run("pattern-only match is quarantined when configured", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Quarantine.Enabled = true
		cfg.Scanner.HeuristicAction = "quarantine"
		fq, rn := &fakeQuarantine{}, &recordNotifier{}

		if Respond(context.Background(), cfg, fq, rn, "/x", []*ScanResult{{SignatureName: "php.shell", SignatureType: "HEX"}}, nil) != ActionQuarantined {
			t.Error("heuristic_action=quarantine must quarantine")
		}
	})

	t.Run("a hash match wins over a pattern match", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Quarantine.Enabled = true
		cfg.Scanner.HeuristicAction = "alert"
		fq, rn := &fakeQuarantine{}, &recordNotifier{}

		mixed := []*ScanResult{{SignatureName: "php.shell", SignatureType: "HEX"}, {SignatureName: "Known.Bad", SignatureType: "MD5"}}
		if Respond(context.Background(), cfg, fq, rn, "/x", mixed, nil) != ActionQuarantined {
			t.Fatal("a file with a hash match must be quarantined")
		}
		if rn.got[0].Heuristic || rn.got[0].Signature != "Known.Bad" {
			t.Errorf("notification must describe the hash match: %+v", rn.got[0])
		}
	})

	t.Run("nil notifier", func(t *testing.T) {
		cfg := &config.Config{}
		Respond(context.Background(), cfg, nil, nil, "/x", results, nil)
	})
}

func TestTierOf(t *testing.T) {
	for sig, want := range map[string]Tier{
		"MD5": TierHash, "SHA256": TierHash, "RFXN-MD5": TierHash, "RFXN-MDB": TierHash,
		"ClamAV-SHA1": TierHash, "ClamAV-MDB": TierHash,
		"HEX": TierHeuristic, "RFXN-NDB": TierHeuristic, "ClamAV-NDB": TierHeuristic,
	} {
		if got := TierOf(sig); got != want {
			t.Errorf("TierOf(%q) = %v, want %v", sig, got, want)
		}
	}

	if HeuristicOnly(nil) {
		t.Error("no results is not a heuristic-only detection")
	}
}
