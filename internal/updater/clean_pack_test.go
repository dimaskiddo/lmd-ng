package updater

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func buildPack(t *testing.T, entries []tarEntry) []byte {
	t.Helper()

	path := filepath.Join(t.TempDir(), "pack.tgz")
	writeArchive(t, path, entries)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func reg(name, body string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755}, body: body}
}

func TestExtractCleanRulesKeepsOnlyPlainStockRules(t *testing.T) {
	pack := buildPack(t, wantEntries())
	archive := filepath.Join(t.TempDir(), "pack.tgz")

	if err := os.WriteFile(archive, pack, 0o600); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "clean")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	mine := filepath.Join(dir, "custom.mine")
	if err := os.WriteFile(mine, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}

	n, err := extractCleanRules(archive, dir)
	if err != nil || n != 2 {
		t.Fatalf("wrote %d rules, err %v", n, err)
	}

	entries, _ := os.ReadDir(dir)

	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}

	if strings.Join(got, ",") != "custom.mine,ok.rule,php.inject.n1zb" {
		t.Fatalf("folder holds %v", got)
	}

	if b, _ := os.ReadFile(mine); string(b) != "mine" {
		t.Fatal("an operator rule was overwritten")
	}

	info, err := os.Stat(filepath.Join(dir, "php.inject.n1zb"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("a rule must be data, not an executable: %v %v", info, err)
	}

	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape")); err == nil {
		t.Fatal("an entry escaped the folder")
	}
}

func wantEntries() []tarEntry {
	return []tarEntry{
		{hdr: tar.Header{Name: "clean/", Typeflag: tar.TypeDir}},
		reg("clean/php.inject.n1zb", "sed -i 's/x//' \"$1\"\n"),
		reg("./clean/ok.rule", "sed -i 's/y//' \"$1\"\n"),
		reg("clean/custom.theirs", "x"),
		reg("clean/../escape", "x"),
		reg("clean/sub/deep", "x"),
		reg("clean/.hidden", "x"),
		{hdr: tar.Header{Name: "clean/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}},
		reg("clean/big", strings.Repeat("a", maxCleanRuleSize+1)),
		reg("other/rule", "x"),
	}
}

// cleanPackServer serves the pack with its checksum sidecar and counts hits on the pack.
func cleanPackServer(t *testing.T, pack []byte, sidecar string, version string) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var packHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clean.tgz":
			packHits.Add(1)
			w.Write(pack)
		case "/clean.tgz.sha256":
			if sidecar == "" {
				sidecar = fmt.Sprintf("%x  clean.tgz\n", sha256.Sum256(pack))
			}

			w.Write([]byte(sidecar))
		case "/maldet.sigs.ver":
			w.Write([]byte(version))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	return srv, &packHits
}

func cleanPackConfig(t *testing.T, srv *httptest.Server) *config.Config {
	t.Helper()

	cfg := &config.Config{}
	cfg.App.SignaturesDir = t.TempDir()
	cfg.Updater.AutoUpdateSignatures = true
	cfg.Quarantine.Clean = true
	cfg.Updater.SignatureVersionURL = srv.URL + "/maldet.sigs.ver"
	cfg.Updater.SignaturePackURL = srv.URL + "/never.tgz"
	cfg.Updater.CleanPackURL = srv.URL + "/clean.tgz"
	cfg.Updater.SignatureChecksumSuffix = ".sha256"
	cfg.Updater.RemoteURITimeout = "5s"

	return cfg
}

func TestUpdateFetchesRulesWhenSignaturesAreCurrentButRulesAreMissing(t *testing.T) {
	pack := buildPack(t, []tarEntry{reg("clean/php.inject.n1zb", "sed -i 's/x//' \"$1\"\n")})
	srv, hits := cleanPackServer(t, pack, "", "7")
	cfg := cleanPackConfig(t, srv)

	if err := os.WriteFile(filepath.Join(cfg.App.SignaturesDir, "maldet.sigs.ver"), []byte("7"), 0o644); err != nil {
		t.Fatal(err)
	}

	u := NewUpdater(cfg)

	if _, err := u.Update(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(cfg.CleanRulesDir(), "php.inject.n1zb")); err != nil {
		t.Fatalf("rule not installed: %v", err)
	}

	if _, err := u.Update(t.Context()); err != nil {
		t.Fatal(err)
	}

	if n := hits.Load(); n != 1 {
		t.Fatalf("pack downloaded %d times; once the rules exist and the signatures are current it must not be", n)
	}

	if left, _ := filepath.Glob(filepath.Join(cfg.App.SignaturesDir, "cleanpack-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestUpdateSkipsTheRulePackWhileCleaningIsOff(t *testing.T) {
	srv, hits := cleanPackServer(t, buildPack(t, []tarEntry{reg("clean/a", "sed -i 's/x//' \"$1\"\n")}), "", "7")
	cfg := cleanPackConfig(t, srv)
	cfg.Quarantine.Clean = false

	if err := os.WriteFile(filepath.Join(cfg.App.SignaturesDir, "maldet.sigs.ver"), []byte("7"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := NewUpdater(cfg).Update(t.Context()); err != nil {
		t.Fatal(err)
	}

	if n := hits.Load(); n != 0 {
		t.Fatalf("pack downloaded %d times with cleaning off", n)
	}
}

func TestUpdateRefusesARulePackWithTheWrongChecksum(t *testing.T) {
	pack := buildPack(t, []tarEntry{reg("clean/php.inject.n1zb", "x")})
	srv, _ := cleanPackServer(t, pack, strings.Repeat("0", 64)+"  clean.tgz\n", "7")
	cfg := cleanPackConfig(t, srv)

	if err := os.WriteFile(filepath.Join(cfg.App.SignaturesDir, "maldet.sigs.ver"), []byte("7"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A failed rule pack never fails the signature update.
	if _, err := NewUpdater(cfg).Update(t.Context()); err != nil {
		t.Fatal(err)
	}

	if entries, _ := os.ReadDir(cfg.CleanRulesDir()); len(entries) != 0 {
		t.Fatalf("unverified rules were installed: %v", entries)
	}
}

func TestUpdateRulePackOverTheSizeCapFails(t *testing.T) {
	pack := bytes.Repeat([]byte{1}, maxCleanPackSize+1)
	srv, _ := cleanPackServer(t, pack, "", "7")
	cfg := cleanPackConfig(t, srv)

	if err := NewUpdater(cfg).updateCleanRules(t.Context()); err == nil {
		t.Fatal("an oversized rule pack must be refused")
	}
}
