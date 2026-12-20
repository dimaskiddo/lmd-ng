package scanner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

type engineFixture struct {
	cfg     *config.Config
	content []byte
	md5     string
	sha256  string
}

func newEngineFixture(t *testing.T, files map[string]string) *engineFixture {
	t.Helper()

	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.App.SignaturesDir = dir
	cfg.App.ClamAVDir = filepath.Join(dir, "clamav")

	content := []byte("this is the sample malware body")
	m := md5.Sum(content)
	sh := sha256.Sum256(content)
	f := &engineFixture{cfg: cfg, content: content, md5: hex.EncodeToString(m[:]), sha256: hex.EncodeToString(sh[:])}

	for rel, body := range files {
		body = replaceAll(body, "{MD5}", f.md5)
		body = replaceAll(body, "{SHA256}", f.sha256)

		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return f
}

func replaceAll(s, old, new string) string {
	return string(bytes.ReplaceAll([]byte(s), []byte(old), []byte(new)))
}

func (f *engineFixture) scan(t *testing.T, path string) []*ScanResult {
	t.Helper()

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	res, err := e.Scan(context.Background(), bytes.NewReader(f.content), path)
	if err != nil {
		t.Fatal(err)
	}

	return res
}

func TestLMDEngineDetectsMD5AndSHA256(t *testing.T) {
	md5Fix := newEngineFixture(t, map[string]string{"dat/md5v2.dat": "{MD5}:31:php.shell.1\n"})
	res := md5Fix.scan(t, "/var/www/a.php")
	if len(res) != 1 || res[0].SignatureType != "MD5" || res[0].SignatureName != "php.shell.1" {
		t.Fatalf("md5 detection: %+v", res)
	}

	shaFix := newEngineFixture(t, map[string]string{"dat/sha256v2.dat": "{SHA256}:31:php.shell.2\n"})
	res = shaFix.scan(t, "/var/www/a.php")
	if len(res) != 1 || res[0].SignatureType != "SHA256" || res[0].DetectionID != "sha256."+shaFix.sha256 {
		t.Fatalf("sha256 detection: %+v", res)
	}
}

func TestLMDEngineRFXNHash(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"rfxn/rfxn.hdb": "{MD5}:31:Rfxn.Test.Sig\n"})

	res := f.scan(t, "/var/www/a.php")
	if len(res) != 1 || res[0].SignatureType != "RFXN-MD5" || res[0].SignatureName != "Rfxn.Test.Sig" {
		t.Fatalf("rfxn detection: %+v", res)
	}

}

func TestLMDEngineNoMatch(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"dat/md5v2.dat": "ffffffffffffffffffffffffffffffff:1:other\n"})
	if res := f.scan(t, "/x"); len(res) != 0 {
		t.Fatalf("unexpected detection: %+v", res)
	}
}

func TestClamAVEngineDetectsHDB(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"clamav/test.hdb": "{MD5}:31:ClamAV.Test.Sig\n"})

	e, err := NewClamAVSignatureEngine(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	res, err := e.Scan(context.Background(), bytes.NewReader(f.content), "/x")
	if err != nil || len(res) != 1 || res[0].SignatureType != "ClamAV-MD5" || res[0].DetectionID != "clamav.md5."+f.md5 {
		t.Fatalf("clamav detection: %+v err=%v", res, err)
	}
}

func TestHeuristicsRunOnlyWhenEnabled(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"dat/hex.dat": "7468697320697320746865:Hex.Test.Sig\n"}) // "this is the"

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	res, _ := e.ScanHeuristics(context.Background(), bytes.NewReader(f.content), "/x")
	if len(res) != 0 {
		t.Fatalf("HEX must stay off unless enabled_heuristics includes hex: %+v", res)
	}

	f.cfg.Scanner.EnabledHeuristics = []string{"hex"}
	f.cfg.Scanner.HexDepth = 4096

	res, err = e.ScanHeuristics(context.Background(), bytes.NewReader(f.content), "/x")
	if err != nil || len(res) != 1 || res[0].SignatureType != "HEX" {
		t.Fatalf("hex heuristic: %+v err=%v", res, err)
	}
}

func TestBarePipelineRunsHashBeforeHeuristics(t *testing.T) {
	f := newEngineFixture(t, map[string]string{
		"dat/md5v2.dat": "{MD5}:31:Hash.First\n",
		"dat/hex.dat":   "7468697320697320746865:Hex.Second\n",
	})
	f.cfg.Scanner.EnabledHeuristics = []string{"hex"}

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	res, err := (*Pipeline)(nil).Scan(context.Background(), []SignatureEngine{e}, bytes.NewReader(f.content), "/x")
	if err != nil || len(res) != 1 || res[0].SignatureName != "Hash.First" {
		t.Fatalf("hash pass must win over heuristics: %+v err=%v", res, err)
	}
}

type countingReader struct {
	*bytes.Reader
	read int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.read += n

	return n, err
}

func TestBarePipelineHashesOncePerFile(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"dat/md5v2.dat": "{MD5}:31:Hash.First\n"})

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	clean := bytes.Repeat([]byte("clean"), 20000)
	r := &countingReader{Reader: bytes.NewReader(clean)}

	res, err := (*Pipeline)(nil).Scan(context.Background(), []SignatureEngine{e, e, e}, r, "/x")
	if err != nil || len(res) != 0 {
		t.Fatalf("clean file: %+v err=%v", res, err)
	}

	if r.read >= 2*len(clean) {
		t.Errorf("read %d bytes for %d-byte file across 3 engines; digests were not shared", r.read, len(clean))
	}
}

func TestComputeDigestsHashesOnlyWhatWasAskedFor(t *testing.T) {
	content := bytes.Repeat([]byte("x"), 5000)

	r := &countingReader{Reader: bytes.NewReader(content)}
	d, err := computeDigests(context.Background(), r, hashMD5)
	if err != nil {
		t.Fatal(err)
	}

	want := md5.Sum(content)
	if d.md5 != hex.EncodeToString(want[:]) || d.sha1 != "" || d.sha256 != "" || d.size != int64(len(content)) {
		t.Fatalf("md5-only digests wrong: %+v", d)
	}

	r = &countingReader{Reader: bytes.NewReader(content)}
	d, err = computeDigests(context.Background(), r, 0)
	if err != nil || d.size != int64(len(content)) || r.read != 0 {
		t.Fatalf("nothing wanted: digests=%+v read=%d err=%v; the file must not be read", d, r.read, err)
	}
}

func TestEngineWantsFollowLoadedSignatures(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"dat/md5v2.dat": "{MD5}:31:Only.Md5\n"})

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	if got := e.wants(); got != hashMD5 {
		t.Fatalf("wants = %b, want only MD5 (%b)", got, hashMD5)
	}

	empty, err := NewLMDSignatureScanner(newEngineFixture(t, nil).cfg)
	if err != nil {
		t.Fatal(err)
	}

	if got := empty.wants(); got != 0 {
		t.Fatalf("an engine without hash signatures wants %b, want 0", got)
	}
}

func clamavEngine(t *testing.T, files map[string]string, heuristics ...string) *ClamAVSignatureEngine {
	t.Helper()

	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := &config.Config{}
	cfg.App.ClamAVDir = dir
	cfg.Scanner.EnabledHeuristics = heuristics

	e, err := NewClamAVSignatureEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return e
}

func TestClamAVFalsePositiveListClearsHashAndPatternDetections(t *testing.T) {
	body := "this file is on ClamAV's false-positive list: MZ-like pattern 1122334455667788"
	sum := md5.Sum([]byte(body))
	hash := hex.EncodeToString(sum[:])
	size := len(body)

	files := map[string]string{
		"x.hdb": fmt.Sprintf("%s:%d:Win.Trojan.Noisy\n", hash, size),
		"x.ndb": "Win.Trojan.NoisyBody:0:*:" + hex.EncodeToString([]byte("false-positive list")) + "\n",
	}

	for _, withFP := range []bool{false, true} {
		f := map[string]string{}
		maps.Copy(f, files)

		if withFP {
			f["x.fp"] = fmt.Sprintf("%s:%d:Win.Trojan.Noisy\n", hash, size)
		}

		e := clamavEngine(t, f, "ndb")

		hashRes, err := e.Scan(context.Background(), strings.NewReader(body), "/x")
		if err != nil {
			t.Fatal(err)
		}

		patternRes, err := e.ScanHeuristics(context.Background(), strings.NewReader(body), "/x")
		if err != nil {
			t.Fatal(err)
		}

		wantHits := 1
		if withFP {
			wantHits = 0
		}

		if len(hashRes) != wantHits || len(patternRes) != wantHits {
			t.Errorf("fp=%v: hash hits %d, pattern hits %d, want %d each", withFP, len(hashRes), len(patternRes), wantHits)
		}
	}
}

func TestClamAVEngineSkipsBodySignaturesWhenTheHeuristicIsOff(t *testing.T) {
	e := clamavEngine(t, map[string]string{"x.ndb": "Win.Body:0:*:1122334455667788\n"})

	if e.db.NDB.TotalCount() != 0 {
		t.Error("NDB signatures were loaded although the ndb heuristic is off")
	}
}

func TestYARARulesLoadFromEveryLMDLocationAndStayHeuristic(t *testing.T) {
	f := newEngineFixture(t, map[string]string{
		"rfxn/rfxn.yara":         `rule Shipped { strings: $a = "sample malware" condition: $a }`,
		"custom.yara":            `rule Custom { strings: $a = "never in the sample" condition: $a }`,
		"custom.yara.d/one.yar":  `rule DirYar { strings: $a = "this is" condition: $a }`,
		"custom.yara.d/two.yara": `rule DirYara { strings: $a = "no such text" condition: $a }`,
		"custom.yara.d/skip.txt": `rule NotLoaded { condition: true }`,
	})

	f.cfg.Scanner.EnabledHeuristics = []string{"yara"}
	f.cfg.Scanner.YARADepth = 1 << 20

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	if e.YARACount() != 4 {
		t.Fatalf("YARACount = %d, want 4 (rfxn, custom, and both custom.yara.d extensions)", e.YARACount())
	}

	res, err := e.ScanHeuristics(context.Background(), bytes.NewReader(f.content), "/x")
	if err != nil || len(res) != 1 || res[0].SignatureType != "YARA" || res[0].SignatureName != "Shipped" {
		t.Fatalf("yara hit: %+v err=%v", res, err)
	}

	if TierOf("YARA") != TierHeuristic {
		t.Fatal("a YARA match must stay in the heuristic tier: alert only, never auto-quarantined")
	}

	f.cfg.Scanner.EnabledHeuristics = []string{"hex"}

	off, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	if off.YARACount() != 0 {
		t.Fatalf("YARA rules must not load unless enabled_heuristics has yara, got %d", off.YARACount())
	}
}

func TestLMDEngineCountsWhatItLoaded(t *testing.T) {
	f := newEngineFixture(t, map[string]string{
		"dat/md5v2.dat":       "{MD5}:31:One\n0123456789abcdef0123456789abcdef:1:Two\n",
		"dat/sha256v2.dat":    "{SHA256}:31:Three\n",
		"dat/hex.dat":         "7468697320697320746865:Hex.One\n",
		"rfxn/rfxn.hdb":       "ffffffffffffffffffffffffffffffff:*:Rfxn.One\n",
		"rfxn/rfxn.mdb":       "100:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee:Rfxn.Mdb\n",
		"rfxn/rfxn.ndb":       "Rfxn.Body:0:*:1122334455667788\nRfxn.Weak:0:*:1122\n",
		"custom.yara":         `rule One { condition: true }`,
		"custom.yara.d/b.yar": `rule Two { condition: true }`,
	})

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	if e.Name() == "" || e.MD5Count() != 2 || e.SHA256Count() != 1 {
		t.Errorf("md5=%d sha256=%d name=%q", e.MD5Count(), e.SHA256Count(), e.Name())
	}

	if e.HEXCount() != 0 || e.YARACount() != 0 {
		t.Errorf("hex=%d yara=%d: both heuristics are off, so none counts", e.HEXCount(), e.YARACount())
	}

	if e.RFXNCount() != 2 {
		t.Errorf("RFXNCount = %d, want the hdb and mdb signatures only while the ndb heuristic is off", e.RFXNCount())
	}

	if e.WeakSkipped() != 1 {
		t.Errorf("WeakSkipped = %d, want the one 2-byte body signature", e.WeakSkipped())
	}

	f.cfg.Scanner.EnabledHeuristics = []string{"hex", "ndb", "yara"}

	on, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	if on.HEXCount() != 1 || on.YARACount() != 2 || on.RFXNCount() != 3 {
		t.Errorf("hex=%d yara=%d rfxn=%d, want 1, 2, 3", on.HEXCount(), on.YARACount(), on.RFXNCount())
	}
}

func TestLMDEngineWithoutRFXNHasNoRFXNCounts(t *testing.T) {
	e, err := NewLMDSignatureScanner(newEngineFixture(t, nil).cfg)
	if err != nil {
		t.Fatal(err)
	}

	if e.RFXNCount() != 0 || e.WeakSkipped() != 0 || e.MD5Count() != 0 || e.SHA256Count() != 0 {
		t.Errorf("an empty signature tree must count nothing: rfxn=%d weak=%d", e.RFXNCount(), e.WeakSkipped())
	}
}

func cldOf(t *testing.T, version int, files map[string]string) []byte {
	t.Helper()

	var payload bytes.Buffer
	gz := gzip.NewWriter(&payload)
	tw := tar.NewWriter(gz)

	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}

	tw.Close()
	gz.Close()

	header := fmt.Sprintf("ClamAV-VDB:01 Jan 2026 00-00 +0000:%d:%d:90:abc:sig:tester:1767225600", version, len(files))

	return append(append([]byte(header), make([]byte, 512-len(header))...), payload.Bytes()...)
}

func TestClamAVEngineCountsAndVersionsFromAContainer(t *testing.T) {
	dir := t.TempDir()
	cld := cldOf(t, 27000, map[string]string{
		"main.hdb": "ffffffffffffffffffffffffffffffff:*:Clam.Hdb\n",
		"main.mdb": "100:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee:Clam.Mdb\n",
		"main.ndb": "Clam.Body:0:*:1122334455667788\nClam.Weak:0:*:1122\n",
	})

	if err := os.WriteFile(filepath.Join(dir, "main.cld"), cld, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, withNDB := range []bool{false, true} {
		cfg := &config.Config{}
		cfg.App.ClamAVDir = dir

		if withNDB {
			cfg.Scanner.EnabledHeuristics = []string{"ndb"}
		}

		e, err := NewClamAVSignatureEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}

		if got := e.CVDVersions(); len(got) != 1 || got["main.cld"] != 27000 {
			t.Errorf("CVDVersions = %v", got)
		}

		wantNDB, wantTotal, wantWeak := 0, 2, 0
		if withNDB {
			wantNDB, wantTotal, wantWeak = 1, 3, 1
		}

		if e.Name() == "" || e.HDBCount() != 1 || e.MDBCount() != 1 || e.NDBCount() != wantNDB || e.TotalSignatures() != wantTotal || e.WeakSkipped() != wantWeak {
			t.Errorf("ndb=%v: hdb=%d mdb=%d ndb=%d total=%d weak=%d", withNDB, e.HDBCount(), e.MDBCount(), e.NDBCount(), e.TotalSignatures(), e.WeakSkipped())
		}
	}
}

func TestClamAVEngineWithFlatFilesHasNoVersions(t *testing.T) {
	e := clamavEngine(t, map[string]string{"t.hdb": "ffffffffffffffffffffffffffffffff:*:Clam.Hdb\n"})

	if e.CVDVersions() != nil || e.HDBCount() != 1 {
		t.Errorf("versions %v hdb %d", e.CVDVersions(), e.HDBCount())
	}
}

func TestClamAVEngineFailsOnAMissingDatabaseDirectory(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.ClamAVDir = filepath.Join(t.TempDir(), "missing")

	if _, err := NewClamAVSignatureEngine(cfg); err == nil {
		t.Fatal("a missing database directory must be an error")
	}
}

func TestEnginesStopOnACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	f := newEngineFixture(t, map[string]string{"dat/md5v2.dat": "{MD5}:31:Sig\n", "dat/hex.dat": "7468697320697320746865:Hex.One\n"})
	f.cfg.Scanner.EnabledHeuristics = []string{"hex"}

	lmd, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := lmd.Scan(ctx, bytes.NewReader(f.content), "/x"); err == nil {
		t.Error("LMD hash scan ignored the cancelled context")
	}

	if _, err := lmd.ScanHeuristics(ctx, bytes.NewReader(f.content), "/x"); err == nil {
		t.Error("LMD heuristic scan ignored the cancelled context")
	}

	clam := clamavEngine(t, map[string]string{"t.hdb": "ffffffffffffffffffffffffffffffff:*:Sig\n", "t.ndb": "Clam.Body:0:*:1122334455667788\n"}, "ndb")

	if _, err := clam.Scan(ctx, bytes.NewReader(f.content), "/x"); err == nil {
		t.Error("ClamAV hash scan ignored the cancelled context")
	}

	if _, err := clam.ScanHeuristics(ctx, bytes.NewReader(f.content), "/x"); err == nil {
		t.Error("ClamAV heuristic scan ignored the cancelled context")
	}
}
