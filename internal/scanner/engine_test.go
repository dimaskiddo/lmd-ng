package scanner

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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
	cfg.Scanner.HashAllowlistPaths = []string{"/usr/bin"}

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

func TestLMDEngineRFXNHashAndAllowlist(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"rfxn/rfxn.hdb": "{MD5}:31:Rfxn.Test.Sig\n"})

	res := f.scan(t, "/var/www/a.php")
	if len(res) != 1 || res[0].SignatureType != "RFXN-MD5" || res[0].SignatureName != "Rfxn.Test.Sig" {
		t.Fatalf("rfxn detection: %+v", res)
	}

	if res := f.scan(t, "/usr/bin/tool"); len(res) != 0 {
		t.Fatalf("allowlisted path must suppress RFXN match: %+v", res)
	}

	if res := f.scan(t, "/usr/binx/tool"); len(res) != 1 {
		t.Fatalf("/usr/binx is outside the /usr/bin allowlist: %+v", res)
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

func TestScanDataWithEnginesRunsHashBeforeHeuristics(t *testing.T) {
	f := newEngineFixture(t, map[string]string{
		"dat/md5v2.dat": "{MD5}:31:Hash.First\n",
		"dat/hex.dat":   "7468697320697320746865:Hex.Second\n",
	})
	f.cfg.Scanner.EnabledHeuristics = []string{"hex"}

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	res, err := ScanDataWithEngines(context.Background(), []SignatureEngine{e}, bytes.NewReader(f.content), "/x")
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

func TestScanDataWithEnginesHashesOncePerFile(t *testing.T) {
	f := newEngineFixture(t, map[string]string{"dat/md5v2.dat": "{MD5}:31:Hash.First\n"})

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	clean := bytes.Repeat([]byte("clean"), 20000)
	r := &countingReader{Reader: bytes.NewReader(clean)}

	res, err := ScanDataWithEngines(context.Background(), []SignatureEngine{e, e, e}, r, "/x")
	if err != nil || len(res) != 0 {
		t.Fatalf("clean file: %+v err=%v", res, err)
	}

	if r.read >= 2*len(clean) {
		t.Errorf("read %d bytes for %d-byte file across 3 engines; digests were not shared", r.read, len(clean))
	}
}
