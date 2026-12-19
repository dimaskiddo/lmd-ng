package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/scanner/archive"
)

// markerEngine reports a hash match for content containing "EVIL" and a
// pattern match for content containing "PATTERN".
type markerEngine struct{ heuristicRuns int }

func (e *markerEngine) Name() string { return "marker" }

func (e *markerEngine) Scan(_ context.Context, r io.ReadSeeker, _ string) ([]*ScanResult, error) {
	data, _ := io.ReadAll(r)
	if bytes.Contains(data, []byte("EVIL")) {
		return []*ScanResult{{SignatureName: "Known.Bad", SignatureType: "MD5", DetectionID: "md5.abc"}}, nil
	}

	return nil, nil
}

func (e *markerEngine) ScanHeuristics(ctx context.Context, r io.ReadSeeker, _ string) ([]*ScanResult, error) {
	e.heuristicRuns++

	if InTrustedZone(ctx) {
		return nil, nil
	}

	data, _ := io.ReadAll(r)
	if bytes.Contains(data, []byte("PATTERN")) {
		return []*ScanResult{{SignatureName: "php.shell", SignatureType: "HEX", DetectionID: "hex.1"}}, nil
	}

	return nil, nil
}

func archiveConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()
	cfg.Scanner.Archive = config.ArchiveConfig{
		Enabled: true, MaxDepth: 3, MaxEntries: 1000, MaxEntrySize: "10M", MaxTotalSize: "100M",
		MaxRatio: 100, Timeout: "30s", MaxArchiveSize: "100M",
	}

	return cfg
}

func zipOf(t *testing.T, files ...[2]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	for _, f := range files {
		w, _ := zw.Create(f[0])
		w.Write([]byte(f[1]))
	}

	zw.Close()

	return buf.Bytes()
}

func scanBytes(t *testing.T, p *Pipeline, e SignatureEngine, data []byte, path string) []*ScanResult {
	t.Helper()

	res, err := p.Scan(context.Background(), []SignatureEngine{e}, bytes.NewReader(data), path)
	if err != nil {
		t.Fatal(err)
	}

	return res
}

func TestArchiveWithMaliciousEntryIsDetectedAsTheArchive(t *testing.T) {
	p := NewPipeline(archiveConfig(t))
	data := zipOf(t, [2]string{"readme.txt", "hello"}, [2]string{"dir/payload.php", "this is EVIL"})

	res := scanBytes(t, p, &markerEngine{}, data, "/uploads/pack.zip")
	if len(res) != 1 {
		t.Fatalf("results = %v, want one", res)
	}

	r := res[0]
	entry, id, ok := ArchiveEntry(r.DetectionID)

	if r.FilePath != "/uploads/pack.zip" || !ok || entry != "dir/payload.php" || id != "md5.abc" || r.SignatureName != "Known.Bad" {
		t.Errorf("result = %+v (entry %q id %q ok %v); the archive itself must be the reported file", r, entry, id, ok)
	}

	if got := NewDetection(r.FilePath, res, ActionQuarantined); got.Entry != "dir/payload.php" || got.Heuristic {
		t.Errorf("detection = %+v", got)
	}
}

func TestMaliciousFileInsideNestedArchiveIsFound(t *testing.T) {
	inner := zipOf(t, [2]string{"deep.php", "EVIL"})
	outer := zipOf(t, [2]string{"inner.zip", string(inner)})

	res := scanBytes(t, NewPipeline(archiveConfig(t)), &markerEngine{}, outer, "/x/outer.zip")
	if len(res) != 1 {
		t.Fatalf("results = %v", res)
	}

	if entry, _, _ := ArchiveEntry(res[0].DetectionID); entry != "inner.zip!/deep.php" {
		t.Errorf("entry = %q", entry)
	}
}

func TestPatternMatchInsideArchiveIsWeakAndHashMatchWins(t *testing.T) {
	p := NewPipeline(archiveConfig(t))

	weak := zipOf(t, [2]string{"a.php", "PATTERN"})
	res := scanBytes(t, p, &markerEngine{}, weak, "/x/a.zip")

	if len(res) != 1 || !HeuristicOnly(res) {
		t.Fatalf("results = %v, want one pattern-only result", res)
	}

	both := zipOf(t, [2]string{"a.php", "PATTERN"}, [2]string{"b.php", "EVIL"})
	res = scanBytes(t, p, &markerEngine{}, both, "/x/b.zip")

	if len(res) != 1 || HeuristicOnly(res) || res[0].SignatureName != "Known.Bad" {
		t.Errorf("a hash match later in the archive must win over an earlier pattern match: %v", res)
	}
}

func TestCleanArchiveAndPlainFilesAreUnaffected(t *testing.T) {
	p := NewPipeline(archiveConfig(t))
	e := &markerEngine{}

	if res := scanBytes(t, p, e, zipOf(t, [2]string{"ok.txt", "fine"}), "/x/ok.zip"); len(res) != 0 {
		t.Errorf("clean archive reported: %v", res)
	}

	if res := scanBytes(t, p, e, []byte("plain EVIL file"), "/x/plain.txt"); len(res) != 1 || res[0].DetectionID != "md5.abc" {
		t.Errorf("plain file result = %v", res)
	}

	if got := p.ArchiveCounters(); got.Scanned != 1 {
		t.Errorf("counters = %+v, want exactly the one archive opened", got)
	}
}

func TestArchiveScanningCanBeSwitchedOff(t *testing.T) {
	cfg := archiveConfig(t)
	cfg.Scanner.Archive.Enabled = false

	res := scanBytes(t, NewPipeline(cfg), &markerEngine{}, zipOf(t, [2]string{"a", "EVIL"}), "/x/a.zip")
	if len(res) != 0 {
		t.Errorf("archive contents scanned although archive.enabled is false: %v", res)
	}
}

func TestPasswordProtectedEntriesAreSkippedAndCounted(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	raw, _ := zw.CreateRaw(&zip.FileHeader{Name: "locked.php", Method: zip.Store, Flags: 0x1, CompressedSize64: 4, UncompressedSize64: 4})
	raw.Write([]byte("xxxx"))
	zw.Close()

	p := NewPipeline(archiveConfig(t))

	if res := scanBytes(t, p, &markerEngine{}, buf.Bytes(), "/x/locked.zip"); len(res) != 0 {
		t.Errorf("an encrypted entry must be skipped, got %v", res)
	}

	if got := p.ArchiveCounters(); got.PasswordProtected != 1 {
		t.Errorf("counters = %+v, want the password-protected archive counted", got)
	}
}

func storedZip(t *testing.T, name string, body []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	w, _ := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	w.Write(body)
	zw.Close()

	return buf.Bytes()
}

func TestBigArchiveContainerBytesAreNotScannedForPatterns(t *testing.T) {
	p := NewPipeline(archiveConfig(t))
	e := &markerEngine{}

	scanBytes(t, p, e, storedZip(t, "a.txt", bytes.Repeat([]byte("a"), rawPatternMaxArchive+1)), "/x/big.zip")

	if e.heuristicRuns != 1 {
		t.Errorf("pattern pass ran %d times, want 1 (the entry only, not the packed container)", e.heuristicRuns)
	}
}

func TestScriptWithSmallArchiveGluedOnIsStillPatternScanned(t *testing.T) {
	p := NewPipeline(archiveConfig(t))

	shell := append(zipOf(t, [2]string{"a.txt", "harmless"}), []byte("<?php PATTERN ?>")...)

	res := scanBytes(t, p, &markerEngine{}, shell, "/var/www/up/shell.php")
	if len(res) != 1 || res[0].SignatureName != "php.shell" {
		t.Fatalf("script hidden behind a valid archive: %v", res)
	}
}

func TestDamagedArchiveFallsBackToPlainScan(t *testing.T) {
	data := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("EVIL"), 20)...)

	res := scanBytes(t, NewPipeline(archiveConfig(t)), &markerEngine{}, data, "/x/broken.zip")
	if len(res) != 1 || res[0].DetectionID != "md5.abc" {
		t.Errorf("a damaged archive is still a file to scan: %v", res)
	}
}

func TestArchiveBombIsCutOffAndCounted(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("zeros.bin")
	chunk := make([]byte, 1<<20)
	for i := 0; i < 48; i++ {
		w.Write(chunk)
	}
	zw.Close()

	cfg := archiveConfig(t)
	cfg.Scanner.Archive.MaxEntrySize = "1G"
	p := NewPipeline(cfg)

	if res := scanBytes(t, p, &markerEngine{}, buf.Bytes(), "/x/bomb.zip"); len(res) != 0 {
		t.Errorf("bomb produced results: %v", res)
	}

	if got := p.ArchiveCounters(); got.Partial != 1 {
		t.Errorf("counters = %+v, want the archive counted as partly scanned", got)
	}
}

func TestEntriesInTrustedZonesGetHashSignaturesOnly(t *testing.T) {
	cfg := archiveConfig(t)
	cfg.Scanner.HeuristicExcludePaths = []string{"/home/*/.wine/**"}
	p := NewPipeline(cfg)

	pattern := zipOf(t, [2]string{"a.php", "PATTERN"})
	if res := scanBytes(t, p, &markerEngine{}, pattern, "/home/u/.wine/drive_c/a.zip"); len(res) != 0 {
		t.Errorf("pattern match inside an archive in a Wine prefix reported: %v", res)
	}

	evil := zipOf(t, [2]string{"a.php", "EVIL"})
	if res := scanBytes(t, p, &markerEngine{}, evil, "/home/u/.wine/drive_c/b.zip"); len(res) != 1 {
		t.Errorf("a hash match inside an archive in a Wine prefix must still be reported: %v", res)
	}
}

func TestArchiveEntryRoundTrip(t *testing.T) {
	for _, entry := range []string{"a.php", "dir/with :: odd name.php", "x.zip!/y.php"} {
		id := "archive:" + entry + archiveSep + "md5.dead"

		gotEntry, gotID, ok := ArchiveEntry(id)
		if !ok || gotEntry != entry || gotID != "md5.dead" {
			t.Errorf("ArchiveEntry(%q) = %q %q %v", id, gotEntry, gotID, ok)
		}
	}

	if _, id, ok := ArchiveEntry("md5.plain"); ok || id != "md5.plain" {
		t.Error("an ordinary DetectionID is not an archive entry")
	}
}

func TestSizeGateAllowsBigArchivesButNotBigPlainFiles(t *testing.T) {
	g := SizeGate{Max: 20 << 20, ArchiveMax: 100 << 20}
	zipHead := func() []byte { return []byte("PK\x03\x04....") }
	textHead := func() []byte { return []byte("<?php echo 1;") }

	for name, tc := range map[string]struct {
		size int64
		head func() []byte
		want bool
	}{
		"small plain":          {1 << 20, textHead, true},
		"big plain":            {50 << 20, textHead, false},
		"big archive":          {50 << 20, zipHead, true},
		"archive past its cap": {150 << 20, zipHead, false},
		"exactly at the limit": {20 << 20, textHead, true},
	} {
		if got := g.Allow(tc.size, tc.head); got != tc.want {
			t.Errorf("%s: Allow = %v, want %v", name, got, tc.want)
		}
	}

	if g.Ceiling() != 100<<20 || (SizeGate{Max: 20 << 20}).Ceiling() != 20<<20 || (SizeGate{}).Ceiling() != 0 {
		t.Error("ceiling wrong")
	}
	if !(SizeGate{}).Allow(1<<40, textHead) {
		t.Error("no limit means every size is allowed")
	}
}

func TestWalkerDoesNotLetArchiveExtensionsHideArchives(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "a.zip", "b.tar", "c.rar", "d.log", "e.iso", "f.tar.gz", "g.jar", "H.ZIP")

	cfg := &config.Config{}
	cfg.Scanner.ScanIgnoreFilePatterns = []string{".zip", ".tar", ".rar", ".log", ".iso", "*.tar.gz", ".jar", "*.ZIP"}

	collect := func() []string {
		w, err := NewWalker(cfg)
		if err != nil {
			t.Fatal(err)
		}

		var names []string
		w.Walk(context.Background(), root, func(p string, _ os.FileInfo) error {
			names = append(names, filepath.Base(p))
			return nil
		})

		return names
	}

	cfg.Scanner.Archive.Enabled = true
	if got := strings.Join(collect(), ","); !strings.Contains(got, "a.zip") || !strings.Contains(got, "b.tar") || !strings.Contains(got, "c.rar") || !strings.Contains(got, "f.tar.gz") || !strings.Contains(got, "g.jar") || !strings.Contains(got, "H.ZIP") || strings.Contains(got, "d.log") || strings.Contains(got, "e.iso") {
		t.Errorf("archive scanning on: walked %s, want archives kept and .log/.iso ignored", got)
	}

	cfg.Scanner.Archive.Enabled = false
	if got := collect(); len(got) != 0 {
		t.Errorf("archive scanning off: the user's ignore list applies as written, walked %v", got)
	}
}

var _ = archive.HeadSize

func TestDecoderPanicBecomesACorruptArchive(t *testing.T) {
	data := zipOf(t, [2]string{"a", "b"})
	sess := archive.NewSession(archive.Limits{MaxDepth: 1, MemoryLimit: 1 << 20, TempDir: t.TempDir()}, int64(len(data)))

	err := walkArchive(context.Background(), sess, bytes.NewReader(data), int64(len(data)), func(string, archive.Content, int64) bool {
		panic("decoder bug")
	})
	if !errors.Is(err, archive.ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

func TestLongEntryNamesAreCappedInResults(t *testing.T) {
	p := NewPipeline(archiveConfig(t))
	name := strings.Repeat("n", 5000) + "\nfake line"

	res := scanBytes(t, p, &markerEngine{}, zipOf(t, [2]string{name, "EVIL"}), "/x/a.zip")
	if len(res) != 1 {
		t.Fatalf("results %v", res)
	}

	entry, _, ok := ArchiveEntry(res[0].DetectionID)
	if !ok || len(entry) != maxEntryLabel {
		t.Errorf("entry label has %d bytes, want %d", len(entry), maxEntryLabel)
	}
}

func TestCatchAllIgnorePatternStillIgnoresEverything(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, "a.zip", "b.txt")

	cfg := &config.Config{}
	cfg.Scanner.Archive.Enabled = true
	cfg.Scanner.ScanIgnoreFilePatterns = []string{"*"}

	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	w.Walk(context.Background(), root, func(p string, _ os.FileInfo) error {
		names = append(names, p)
		return nil
	})

	if len(names) != 0 {
		t.Errorf("a catch-all pattern was dropped: %v", names)
	}
}
