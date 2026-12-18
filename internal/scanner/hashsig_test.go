package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func newHashFixture(t *testing.T, prefix string, hashLen int, line string) *hashScanner {
	t.Helper()

	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.App.SignaturesDir = dir
	cfg.Scanner.HashAllowlistPaths = []string{"/usr/bin"}

	if err := os.MkdirAll(filepath.Join(dir, "dat"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dat", prefix+"v2.dat"), []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	return newHashScanner(cfg, prefix, hashLen)
}

func TestHashScannerLoadsAndChecks(t *testing.T) {
	md5hash := "0123456789abcdef0123456789abcdef"
	s := newHashFixture(t, "md5", 32, md5hash+":1234:{MD5}php.shell.1")

	if s.Count() != 1 {
		t.Fatalf("Count = %d, want 1", s.Count())
	}
	if got := s.Check(md5hash, "/var/www/x.php"); got != "{MD5}php.shell.1" {
		t.Fatalf("Check = %q", got)
	}
	if got := s.Check("ffffffffffffffffffffffffffffffff", "/var/www/x.php"); got != "" {
		t.Fatalf("unknown hash matched: %q", got)
	}
}

func TestHashScannerRejectsWrongLengthHash(t *testing.T) {
	s := newHashFixture(t, "sha256", 64, "0123456789abcdef0123456789abcdef:1:name")
	if s.Count() != 0 {
		t.Fatal("a 32-char hash must not load as SHA256")
	}
}

func TestHashScannerAllowlistRespectsPathBoundary(t *testing.T) {
	hash := "0123456789abcdef0123456789abcdef"
	s := newHashFixture(t, "md5", 32, hash+":1:name")

	if got := s.Check(hash, "/usr/bin/tool"); got != "" {
		t.Error("match under an allowlisted directory must be suppressed")
	}
	if got := s.Check(hash, "/usr/binx/evil"); got == "" {
		t.Error("/usr/binx is not under /usr/bin and must not be allowlisted")
	}
}
