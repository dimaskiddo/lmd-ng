package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// onlyLocalTLS makes every client in the process trust srv and refuse any
// other host, so a command under test never reaches the network.
func onlyLocalTLS(t *testing.T, srv *httptest.Server) {
	t.Helper()

	tr := srv.Client().Transport.(*http.Transport).Clone()
	dialer := &net.Dialer{}

	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, _, _ := net.SplitHostPort(addr); host != "127.0.0.1" {
			return nil, errors.New("no network in tests: " + addr)
		}

		return dialer.DialContext(ctx, network, addr)
	}

	saved := http.DefaultTransport
	http.DefaultTransport = tr

	t.Cleanup(func() {
		tr.CloseIdleConnections()

		http.DefaultTransport = saved
	})
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer

	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}

		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

// signatureServer serves a signature pack of one MD5 signature at version ver.
// The returned counter is the number of pack downloads.
func signatureServer(t *testing.T, ver, md5hex, name string) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	pack := tarGz(t, map[string]string{
		"maldet.sigs.ver": ver,
		"md5v2.dat":       md5hex + ":0:" + name + "\n",
	})
	sum := sha256.Sum256(pack)

	var packs atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/maldet.sigs.ver", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(ver)) })
	mux.HandleFunc("/maldet-sigpack.tgz", func(w http.ResponseWriter, _ *http.Request) {
		packs.Add(1)
		w.Write(pack)
	})
	mux.HandleFunc("/maldet-sigpack.tgz.sha256", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(hex.EncodeToString(sum[:]) + "  maldet-sigpack.tgz\n"))
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	onlyLocalTLS(t, srv)

	return srv, &packs
}

func updaterYAML(base string) string {
	return "updater:\n" +
		"  signature_pack_url: " + base + "/maldet-sigpack.tgz\n" +
		"  signature_version_url: " + base + "/maldet.sigs.ver\n" +
		"  clean_pack_url: " + base + "/maldet-cleanv2.tgz\n"
}

func TestUpdateInstallsThenReportsUpToDate(t *testing.T) {
	srv, packs := signatureServer(t, "2025010101", md5Hex(malwareBody), malwareName)
	env := newCLIEnv(t, updaterYAML(srv.URL))

	r, err := env.reportOf(t, "update")
	if err != nil {
		t.Fatalf("update: %v", err)
	}

	if got := find(t, r, "Signatures").Value; got != "updated (version 2025010101)" {
		t.Errorf("Signatures = %q", got)
	}

	if r.Headline != "Signatures updated" {
		t.Errorf("headline = %q", r.Headline)
	}

	// No database server runs, so the reload is only a warning.
	if got := find(t, r, "Reload"); got.Severity != status.Warn {
		t.Errorf("Reload = %+v, want a warning", got)
	}

	dat, err := os.ReadFile(filepath.Join(env.dir, "sigs", "dat", "md5v2.dat"))
	if err != nil || !strings.Contains(string(dat), malwareName) {
		t.Errorf("signature file not installed: %q %v", dat, err)
	}

	ver, err := os.ReadFile(filepath.Join(env.dir, "sigs", "maldet.sigs.ver"))
	if err != nil || string(ver) != "2025010101" {
		t.Errorf("version file = %q %v", ver, err)
	}

	r, err = env.reportOf(t, "update")
	if err != nil {
		t.Fatalf("second update: %v", err)
	}

	if got := find(t, r, "Signatures").Value; got != "already up to date (version 2025010101)" {
		t.Errorf("second Signatures = %q", got)
	}

	if r.Headline != "Signatures are up to date" {
		t.Errorf("second headline = %q", r.Headline)
	}

	if got := packs.Load(); got != 1 {
		t.Errorf("the pack was downloaded %d times, want 1", got)
	}
}

func TestUpdateTellsARunningDatabaseServerToReload(t *testing.T) {
	srv, _ := signatureServer(t, "2025010102", md5Hex(malwareBody), malwareName)
	env := newCLIEnv(t, updaterYAML(srv.URL))
	env.seedSignature(t, md5Hex("something else"), "Other.Signature")
	env.startDBS(t)

	r, err := env.reportOf(t, "update")
	if err != nil {
		t.Fatalf("update: %v", err)
	}

	if got := find(t, r, "Reload"); got.Severity != status.Good || got.Value != "new signatures loaded" {
		t.Errorf("Reload = %+v", got)
	}

	// The reloaded server now knows the signature that came with the pack.
	target := env.file(t, "tree/bad.txt", malwareBody)

	scan, err := env.reportOf(t, "scan", filepath.Dir(target))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	if !strings.Contains(find(t, scan, "Quarantined").Value, malwareName) {
		t.Errorf("the reloaded server did not find the new signature: %+v", scan.Items)
	}
}

func TestUpdateWithTheServerDownFailsAndKeepsTheOldSignatures(t *testing.T) {
	srv, _ := signatureServer(t, "2025010103", md5Hex(malwareBody), malwareName)
	url := srv.URL
	srv.Close()

	env := newCLIEnv(t, updaterYAML(url))
	env.seedSignature(t, md5Hex("old"), "Old.Signature")

	r, err := env.reportOf(t, "update")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if r.Verdict != status.Failed || r.Headline != "Update failed" {
		t.Errorf("verdict %q headline %q", r.Verdict, r.Headline)
	}

	if it := find(t, r, "Update"); it.Severity != status.Fail || it.Value != "failed" {
		t.Errorf("Update = %+v", it)
	}

	dat, err := os.ReadFile(filepath.Join(env.dir, "sigs", "dat", sigDatName))
	if err != nil || !strings.Contains(string(dat), "Old.Signature") {
		t.Errorf("the old signatures changed: %q %v", dat, err)
	}
}

func TestUpdateRefusesAPackWithABadChecksum(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/maldet.sigs.ver", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("9")) })
	mux.HandleFunc("/maldet-sigpack.tgz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write(tarGz(t, map[string]string{"md5v2.dat": "x"}))
	})
	mux.HandleFunc("/maldet-sigpack.tgz.sha256", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat("0", 64) + "  maldet-sigpack.tgz\n"))
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	onlyLocalTLS(t, srv)

	env := newCLIEnv(t, updaterYAML(srv.URL))

	r, err := env.reportOf(t, "update")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if d := find(t, r, "Update").Detail; !strings.Contains(d, "checksum") {
		t.Errorf("failure detail = %q, want the checksum mismatch", d)
	}

	if _, err := os.Stat(filepath.Join(env.dir, "sigs", "dat", sigDatName)); !os.IsNotExist(err) {
		t.Errorf("a pack that failed its checksum was installed: %v", err)
	}
}

func TestUpdateOfARemoteClientHostLeavesSignaturesToTheServer(t *testing.T) {
	env := newCLIEnv(t, "")

	body, err := os.ReadFile(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	remote := strings.Replace(string(body), "server:\n", "server:\n  remote_address: unix:"+filepath.Join(env.dir, "none.sock")+"\n", 1)
	if err := os.WriteFile(env.cfgPath, []byte(remote), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "update")
	if err != nil {
		t.Fatalf("update: %v", err)
	}

	if v := find(t, r, "Signatures").Value; !strings.Contains(v, "kept on the database server at unix:") {
		t.Errorf("Signatures = %q", v)
	}

	if r.Headline != "Nothing to update on this host" {
		t.Errorf("headline = %q", r.Headline)
	}

	if _, err := os.Stat(filepath.Join(env.dir, "sigs", "dat")); !os.IsNotExist(err) {
		t.Errorf("a client-only host downloaded signatures: %v", err)
	}
}

func TestUpdateOfARemoteClientHostFetchesTheCleanerRules(t *testing.T) {
	pack := tarGz(t, map[string]string{"clean/php.base64": "sed -i 's/evil/good/g' \"$1\"\n"})

	mux := http.NewServeMux()
	sum := sha256.Sum256(pack)

	mux.HandleFunc("/maldet-cleanv2.tgz", func(w http.ResponseWriter, _ *http.Request) { w.Write(pack) })
	mux.HandleFunc("/maldet-cleanv2.tgz.sha256", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(hex.EncodeToString(sum[:]) + "  maldet-cleanv2.tgz\n"))
	})
	mux.HandleFunc("/maldet.sigs.ver", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("1")) })

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	onlyLocalTLS(t, srv)

	env := newCLIEnv(t, updaterYAML(srv.URL))

	body, err := os.ReadFile(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := strings.Replace(string(body), "quarantine:\n", "quarantine:\n  clean: true\n", 1)
	cfg = strings.Replace(cfg, "server:\n", "server:\n  remote_address: unix:"+filepath.Join(env.dir, "none.sock")+"\n", 1)

	if err := os.WriteFile(env.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "update")
	if err != nil {
		t.Fatalf("update: %v", err)
	}

	if got := find(t, r, "Cleaner rules").Value; got != "1 loaded" {
		t.Errorf("Cleaner rules = %q", got)
	}

	if r.Headline != "Cleaner rules are up to date" {
		t.Errorf("headline = %q", r.Headline)
	}

	if _, err := os.Stat(filepath.Join(env.dir, "sigs", "clean", "php.base64")); err != nil {
		t.Errorf("the rule file was not installed: %v", err)
	}
}

func TestUpdateOfARemoteClientHostReportsACleanerRuleFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	onlyLocalTLS(t, srv)

	env := newCLIEnv(t, updaterYAML(srv.URL))

	body, err := os.ReadFile(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := strings.Replace(string(body), "quarantine:\n", "quarantine:\n  clean: true\n", 1)
	cfg = strings.Replace(cfg, "server:\n", "server:\n  remote_address: unix:"+filepath.Join(env.dir, "none.sock")+"\n", 1)

	if err := os.WriteFile(env.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "update")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if got := find(t, r, "Cleaner rules"); got.Value != "not updated" || got.Severity != status.Fail {
		t.Errorf("Cleaner rules = %+v", got)
	}
}

func TestVersionNote(t *testing.T) {
	if got := versionNote("updated", ""); got != "updated" {
		t.Errorf("no version: %q", got)
	}

	if got := versionNote("updated", "7"); got != "updated (version 7)" {
		t.Errorf("with version: %q", got)
	}
}
