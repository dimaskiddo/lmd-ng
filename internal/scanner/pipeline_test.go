package scanner

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/pkg/trust"
)

// policyEngine is a hash engine that can also run a heuristic pass.
type policyEngine struct {
	hash, heuristic *ScanResult
	heuristicRuns   int
}

func (e *policyEngine) Name() string { return "policy" }

func (e *policyEngine) Scan(context.Context, io.ReadSeeker, string) ([]*ScanResult, error) {
	if e.hash != nil {
		return []*ScanResult{e.hash}, nil
	}

	return nil, nil
}

func (e *policyEngine) ScanHeuristics(ctx context.Context, _ io.ReadSeeker, _ string) ([]*ScanResult, error) {
	e.heuristicRuns++

	// What real engines do inside a trusted zone: no byte patterns.
	if InTrustedZone(ctx) {
		return nil, nil
	}

	if e.heuristic != nil {
		return []*ScanResult{e.heuristic}, nil
	}

	return nil, nil
}

func policyConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Scanner.HeuristicExcludePaths = []string{"/home/*/.wine/**", "/usr/lib/*/wine/**"}
	cfg.Scanner.IgnoreSignatures = []string{"PUA.*"}

	return cfg
}

func scanPath(t *testing.T, p *Pipeline, e SignatureEngine, path string) []*ScanResult {
	t.Helper()

	res, err := p.Scan(context.Background(), []SignatureEngine{e}, bytes.NewReader([]byte("x")), path)
	if err != nil {
		t.Fatal(err)
	}

	return res
}

func TestPipelineSkipsPatternSignaturesInTrustedZones(t *testing.T) {
	p := NewPipeline(policyConfig())
	e := &policyEngine{heuristic: &ScanResult{SignatureName: "Win.Generic", SignatureType: "ClamAV-NDB"}}

	if res := scanPath(t, p, e, "/home/dev/.wine/drive_c/windows/system32/kernel32.dll"); len(res) != 0 {
		t.Errorf("pattern signatures reported inside a Wine prefix: %v", res)
	}

	if res := scanPath(t, p, e, "/home/dev/Downloads/setup.exe"); len(res) != 1 {
		t.Errorf("pattern signatures must still run outside the zone: %v", res)
	}
}

func TestPipelineTrustedZonesStillRunHashSignatures(t *testing.T) {
	p := NewPipeline(policyConfig())
	e := &policyEngine{hash: &ScanResult{SignatureName: "Known.Bad", SignatureType: "MD5"}}

	if res := scanPath(t, p, e, "/home/dev/.wine/drive_c/dropper.exe"); len(res) != 1 || res[0].SignatureName != "Known.Bad" {
		t.Fatalf("an exact hash match inside a Wine prefix must be reported: %v", res)
	}
}

func TestPipelineZonesCannotBeUsedToHideWebShells(t *testing.T) {
	p := NewPipeline(policyConfig())
	e := &policyEngine{heuristic: &ScanResult{SignatureName: "php.shell", SignatureType: "HEX"}}

	for _, path := range []string{
		"/var/www/html/uploads/.wine/shell.php",
		"/home/site/public_html/.wine/shell.php",
		"/var/www/html/usr/lib/x86_64/wine/shell.php",
	} {
		if res := scanPath(t, p, e, path); len(res) != 1 {
			t.Errorf("web shell hidden by a look-alike directory: %s", path)
		}
	}
}

func TestPipelineIgnoreListHidesOnlyMatchingNames(t *testing.T) {
	p := NewPipeline(policyConfig())

	noisy := &policyEngine{hash: &ScanResult{SignatureName: "PUA.Win.Packer.UPX", SignatureType: "ClamAV-MD5"}}
	if res := scanPath(t, p, noisy, "/x"); len(res) != 0 {
		t.Errorf("ignored signature reported: %v", res)
	}

	real := &policyEngine{hash: &ScanResult{SignatureName: "Win.Trojan.Agent", SignatureType: "ClamAV-MD5"}}
	if res := scanPath(t, p, real, "/x"); len(res) != 1 {
		t.Errorf("real detection lost: %v", res)
	}
}

func TestIgnoredHashHitFallsThroughToLaterEngines(t *testing.T) {
	p := NewPipeline(policyConfig())
	first := &policyEngine{hash: &ScanResult{SignatureName: "PUA.Noise", SignatureType: "MD5"}}
	second := &policyEngine{hash: &ScanResult{SignatureName: "Real.Threat", SignatureType: "SHA256"}}

	res, err := p.Scan(context.Background(), []SignatureEngine{first, second}, bytes.NewReader([]byte("x")), "/x")
	if err != nil || len(res) != 1 || res[0].SignatureName != "Real.Threat" {
		t.Fatalf("results %v err %v, want the second engine's detection", res, err)
	}
}

func TestNilPipelineAppliesNoPolicy(t *testing.T) {
	e := &policyEngine{heuristic: &ScanResult{SignatureName: "x", SignatureType: "HEX"}}

	res, err := (*Pipeline)(nil).Scan(context.Background(), []SignatureEngine{e}, bytes.NewReader([]byte("x")), "/home/u/.wine/a")
	if err != nil || len(res) != 1 {
		t.Fatalf("zero policy must scan everything: %v %v", res, err)
	}
}

func TestPipelineTrustsUnmodifiedPackageFilesOnlyForPatternMatches(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "info")
	os.MkdirAll(info, 0o755)

	body := "stock library"
	sum := md5.Sum([]byte(body))
	os.WriteFile(filepath.Join(info, "pkg.md5sums"), []byte(hex.EncodeToString(sum[:])+"  usr/lib/libstock.so\n"), 0o644)

	p := NewPipeline(&config.Config{})
	os.WriteFile(filepath.Join(root, "status"), []byte("Package: pkg\nVersion: 1\nStatus: install ok installed\n"), 0o644)
	p.trust = trust.NewWithRoots(trust.Roots{DpkgInfo: info, DpkgStatus: filepath.Join(root, "status")})

	run := func(e SignatureEngine, content, path string) []*ScanResult {
		res, err := p.Scan(context.Background(), []SignatureEngine{e}, bytes.NewReader([]byte(content)), path)
		if err != nil {
			t.Fatal(err)
		}

		return res
	}

	pattern := &policyEngine{heuristic: &ScanResult{SignatureName: "Generic.Pattern", SignatureType: "HEX"}}

	if res := run(pattern, body, "/usr/lib/libstock.so"); len(res) != 0 {
		t.Errorf("pattern match on an unmodified package file reported: %v", res)
	}
	if res := run(pattern, body+" trojaned", "/usr/lib/libstock.so"); len(res) != 1 {
		t.Errorf("a modified package file must still be reported: %v", res)
	}

	hash := &policyEngine{hash: &ScanResult{SignatureName: "Known.Bad", SignatureType: "MD5"}}
	if res := run(hash, body, "/usr/lib/libstock.so"); len(res) != 1 {
		t.Errorf("a hash match is never overridden by package trust: %v", res)
	}
}

func TestPipelineAllowlistSkipsFilesAndSignatures(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "tool.exe")
	os.WriteFile(tool, []byte("allowed content"), 0o644)

	data := &allowlist.Data{}
	if _, err := data.AddFile(tool); err != nil {
		t.Fatal(err)
	}
	data.AddSignature("Win.Packed.*")

	p := NewPipeline(&config.Config{})
	p.SetAllowlist(data.Matcher())

	bad := &policyEngine{hash: &ScanResult{SignatureName: "Known.Bad", SignatureType: "MD5"}}

	scan := func(e SignatureEngine, content string) []*ScanResult {
		res, err := p.Scan(context.Background(), []SignatureEngine{e}, bytes.NewReader([]byte(content)), "/anywhere/else/renamed.bin")
		if err != nil {
			t.Fatal(err)
		}

		return res
	}

	if res := scan(bad, "allowed content"); len(res) != 0 {
		t.Errorf("allowlisted content must not be reported, whatever its name or location: %v", res)
	}
	if res := scan(bad, "allowed content!"); len(res) != 1 {
		t.Errorf("changed content is no longer allowed: %v", res)
	}

	packed := &policyEngine{hash: &ScanResult{SignatureName: "Win.Packed.UPX", SignatureType: "ClamAV-MD5"}}
	if res := scan(packed, "other"); len(res) != 0 {
		t.Errorf("an allowed signature name must not be reported: %v", res)
	}
}

func TestAllowlistedFileSkipsPatternSignaturesToo(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "tool.php")
	os.WriteFile(tool, []byte("allowed PATTERN"), 0o644)

	data := &allowlist.Data{}
	if _, err := data.AddFile(tool); err != nil {
		t.Fatal(err)
	}

	p := NewPipeline(archiveConfig(t))
	p.SetAllowlist(data.Matcher())

	e := &markerEngine{}

	if res := scanBytes(t, p, e, []byte("allowed PATTERN"), "/x/tool.php"); len(res) != 0 || e.heuristicRuns != 0 {
		t.Errorf("allowlisted file reported or pattern-scanned: %v (runs %d)", res, e.heuristicRuns)
	}

	if res := scanBytes(t, p, e, []byte("other PATTERN"), "/x/other.php"); len(res) != 1 {
		t.Errorf("a different file must still be pattern-scanned: %v", res)
	}
}

func TestAllowlistedFileInsideArchiveIsNotReported(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "tool.bin")
	os.WriteFile(tool, []byte("EVIL but approved"), 0o644)

	data := &allowlist.Data{}
	if _, err := data.AddFile(tool); err != nil {
		t.Fatal(err)
	}

	p := NewPipeline(archiveConfig(t))
	p.SetAllowlist(data.Matcher())

	zipped := zipOf(t, [2]string{"tool.bin", "EVIL but approved"})
	if res := scanBytes(t, p, &markerEngine{}, zipped, "/x/tools.zip"); len(res) != 0 {
		t.Errorf("allowlisted entry reported: %v", res)
	}
}

func TestPathNeutralIsFalseOnlyForPathDependentVerdicts(t *testing.T) {
	cfg := policyConfig()
	cfg.Scanner.HashAllowlistPaths = []string{"/opt/known"}
	p := NewPipeline(cfg)

	for path, want := range map[string]bool{
		"/home/dev/.wine/a.dll":   false,
		"/opt/known/tool":         false,
		"/var/www/html/index.php": true,
	} {
		if got := p.PathNeutral(path); got != want {
			t.Errorf("PathNeutral(%q) = %v, want %v", path, got, want)
		}
	}

	if !(*Pipeline)(nil).PathNeutral("/x") {
		t.Error("a nil pipeline applies no policy")
	}
}

// quietOnCancel stops the way real engines do: no error, no result.
type quietOnCancel struct{ cancel context.CancelFunc }

func (quietOnCancel) Name() string { return "quiet" }

func (quietOnCancel) Scan(context.Context, io.ReadSeeker, string) ([]*ScanResult, error) {
	return nil, nil
}

func (e quietOnCancel) ScanHeuristics(context.Context, io.ReadSeeker, string) ([]*ScanResult, error) {
	e.cancel()
	return nil, nil
}

func TestCancelledHeuristicPassIsAnErrorNotACleanVerdict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	res, err := NewPipeline(policyConfig()).Scan(ctx, []SignatureEngine{quietOnCancel{cancel}}, bytes.NewReader([]byte("x")), "/srv/a.php")
	if err == nil || len(res) != 0 {
		t.Fatalf("got %v, %v: a scan cut short must not look clean", res, err)
	}
}

func TestHashAllowlistPathsApplyToEveryEngine(t *testing.T) {
	cfg := policyConfig()
	cfg.Scanner.HashAllowlistPaths = []string{"/usr/bin"}

	p := NewPipeline(cfg)
	e := &policyEngine{hash: &ScanResult{SignatureName: "ClamAV.Test", SignatureType: "ClamAV-MD5"}}

	if res := scanPath(t, p, e, "/usr/bin/tool"); len(res) != 0 {
		t.Errorf("a hash match under an allowlisted path was reported: %v", res)
	}

	if res := scanPath(t, p, e, "/usr/binx/tool"); len(res) != 1 {
		t.Errorf("/usr/binx is outside the /usr/bin allowlist: %v", res)
	}
}

func TestAFileRewrittenDuringTheScanIsNotTrustedAsAPackageFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "libx.so")
	if err := os.WriteFile(path, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	time.Sleep(20 * time.Millisecond)

	started := time.Now()

	if _, ok := KeyOf(mustStat(t, f)); !ok {
		t.Skip("no file identity on this platform")
	}

	if !unchangedSince(f, started) {
		t.Fatal("an untouched file was reported as changed")
	}

	time.Sleep(20 * time.Millisecond)

	if _, err := f.WriteAt([]byte("EVIL"), 0); err != nil {
		t.Fatal(err)
	}

	if unchangedSince(f, started) {
		t.Fatal("a file rewritten after the scan began was still trusted")
	}
}

func mustStat(t *testing.T, f *os.File) os.FileInfo {
	t.Helper()

	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	return info
}

func TestClientAllowlistTravelsWithTheContextAndAddsToTheServerList(t *testing.T) {
	serverTool := filepath.Join(t.TempDir(), "server.bin")
	clientTool := filepath.Join(t.TempDir(), "client.bin")
	os.WriteFile(serverTool, []byte("server approved"), 0o644)
	os.WriteFile(clientTool, []byte("client approved"), 0o644)

	server, client := &allowlist.Data{}, &allowlist.Data{}
	if _, err := server.AddFile(serverTool); err != nil {
		t.Fatal(err)
	}
	if _, err := client.AddFile(clientTool); err != nil {
		t.Fatal(err)
	}

	p := NewPipeline(&config.Config{})
	p.SetAllowlist(server.Matcher())
	bad := &policyEngine{hash: &ScanResult{SignatureName: "Known.Bad", SignatureType: "MD5"}}

	scan := func(ctx context.Context, content string) int {
		res, err := p.Scan(ctx, []SignatureEngine{bad}, bytes.NewReader([]byte(content)), "/x/f.bin")
		if err != nil {
			t.Fatal(err)
		}

		return len(res)
	}

	ctx := WithClientAllowlist(context.Background(), client.Matcher())

	if ClientAllowlistFrom(ctx) == nil || ClientAllowlistFrom(context.Background()) != nil {
		t.Fatal("the client list must be on the derived context only")
	}

	if scan(ctx, "client approved") != 0 || scan(ctx, "server approved") != 0 {
		t.Error("with the client list, both lists must apply")
	}

	if scan(context.Background(), "client approved") != 1 {
		t.Error("without the client list, its files are reported")
	}

	if scan(ctx, "never approved") != 1 {
		t.Error("an unlisted file is still reported")
	}

	if got := WithClientAllowlist(context.Background(), nil); ClientAllowlistFrom(got) != nil {
		t.Error("a nil list must leave the context alone")
	}
}
