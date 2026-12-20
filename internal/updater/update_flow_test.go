package updater

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

type sigServer struct {
	*httptest.Server
	packHits atomic.Int32
}

// newSigServer serves a version file, a pack and its sha256 sidecar. The
// sidecar lists sidecarFor, which tests change to tamper with the checksum.
func newSigServer(t *testing.T, version string, pack []byte, sidecarFor []byte) *sigServer {
	t.Helper()

	s := &sigServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/maldet.sigs.ver":
			if version == "" {
				http.Error(w, "down", http.StatusInternalServerError)
				return
			}

			io.WriteString(w, version+"\n")
		case "/sigpack.tgz":
			s.packHits.Add(1)

			if pack == nil {
				http.NotFound(w, r)
				return
			}

			w.Write(pack)
		case "/sigpack.tgz.sha256":
			fmt.Fprintf(w, "%x  sigpack.tgz\n", sha256.Sum256(sidecarFor))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)

	return s
}

func sigConfig(t *testing.T, srv *sigServer) *config.Config {
	t.Helper()

	cfg := &config.Config{}
	cfg.App.SignaturesDir = filepath.Join(t.TempDir(), "sigs")
	cfg.Updater.SignatureVersionURL = srv.URL + "/maldet.sigs.ver"
	cfg.Updater.SignaturePackURL = srv.URL + "/sigpack.tgz"
	cfg.Updater.SignatureChecksumSuffix = ".sha256"
	cfg.Updater.RemoteURITimeout = "5s"

	return cfg
}

func sigPack(t *testing.T) []byte {
	t.Helper()

	return buildPack(t, []tarEntry{
		reg("sigs/maldet.sigs.ver", "7"),
		reg("sigs/md5v2.dat", "d41d8cd98f00b204e9800998ecf8427e:0:{MD5}test.sig\n"),
		reg("sigs/hex.dat", "deadbeef:{HEX}test.hex\n"),
		reg("sigs/unrelated.txt", "ignored"),
	})
}

func TestUpdateLMDSignaturesInstallsNewVersion(t *testing.T) {
	pack := sigPack(t)
	srv := newSigServer(t, "7", pack, pack)
	cfg := sigConfig(t, srv)
	u := NewUpdater(cfg)

	if !u.LastUpdateTime().IsZero() {
		t.Fatal("LastUpdateTime must be zero before the first install")
	}

	changed, err := u.updateLMDSignatures(t.Context())
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}

	if got, _ := os.ReadFile(filepath.Join(cfg.App.SignaturesDir, "dat", "md5v2.dat")); !strings.Contains(string(got), "test.sig") {
		t.Fatalf("md5v2.dat not installed: %q", got)
	}

	if _, err := os.Stat(filepath.Join(cfg.App.SignaturesDir, "unrelated.txt")); err == nil {
		t.Fatal("a file outside the signature set was extracted")
	}

	if v, err := u.CurrentLMDVersion(); err != nil || v != "7" {
		t.Fatalf("version = %q, %v; want 7", v, err)
	}

	if u.LastUpdateTime().IsZero() {
		t.Fatal("LastUpdateTime still zero after an install")
	}

	if left, _ := filepath.Glob(filepath.Join(cfg.App.SignaturesDir, "sigpack-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestUpdateLMDSignaturesSkipsSameVersion(t *testing.T) {
	pack := sigPack(t)
	srv := newSigServer(t, "7", pack, pack)
	cfg := sigConfig(t, srv)

	if err := os.MkdirAll(cfg.App.SignaturesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(cfg.App.SignaturesDir, "maldet.sigs.ver"), []byte("7\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	changed, err := NewUpdater(cfg).updateLMDSignatures(t.Context())
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v, want false/nil", changed, err)
	}

	if n := srv.packHits.Load(); n != 0 {
		t.Fatalf("pack downloaded %d times for a current version", n)
	}
}

func TestUpdateLMDSignaturesFailures(t *testing.T) {
	pack := sigPack(t)

	var notGzip bytes.Buffer
	notGzip.WriteString("this is not a gzip stream")

	var truncated bytes.Buffer
	gz := gzip.NewWriter(&truncated)
	gz.Write(bytes.Repeat([]byte("x"), 4096))
	gz.Close()

	for _, c := range []struct {
		name    string
		version string
		pack    []byte
		sidecar []byte
		want    string
	}{
		{"version fetch fails", "", pack, pack, "remote signature version"},
		{"pack download fails", "8", nil, pack, "download signature package"},
		{"checksum does not match", "8", pack, []byte("something else"), "checksum"},
		{"pack is not a gzip file", "8", notGzip.Bytes(), notGzip.Bytes(), "extract signature package"},
		{"pack is cut off", "8", truncated.Bytes()[:truncated.Len()/2], truncated.Bytes()[:truncated.Len()/2], "extract signature package"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := newSigServer(t, c.version, c.pack, c.sidecar)
			cfg := sigConfig(t, srv)

			changed, err := NewUpdater(cfg).updateLMDSignatures(t.Context())
			if err == nil || changed {
				t.Fatalf("changed=%v err=%v, want failure", changed, err)
			}

			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}

			if _, statErr := os.Stat(filepath.Join(cfg.App.SignaturesDir, "maldet.sigs.ver")); statErr == nil {
				t.Fatal("version file written although the update failed")
			}
		})
	}
}

func TestUpdateRunsLMDAndClamAVTogether(t *testing.T) {
	pack := sigPack(t)
	srv := newSigServer(t, "7", pack, pack)
	cfg := sigConfig(t, srv)
	cfg.Updater.AutoUpdateSignatures = true
	cfg.Updater.ClamAVUpdateEnabled = true
	cfg.Scanner.ClamAVEnabled = true
	cfg.App.ClamAVDir = filepath.Join(t.TempDir(), "clamav")
	cfg.Updater.ClamAVDatabases = []string{"extra.hdb"}

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hash:1:name\n")
	}))
	t.Cleanup(mirror.Close)
	cfg.Updater.ClamAVMirrorURL = mirror.URL

	u := NewUpdater(cfg)
	u.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" {
			return http.DefaultTransport.RoundTrip(r)
		}

		return reply(http.StatusOK, `{"tag_name":"clamav-1.4.9"}`), nil
	})}

	changed, err := u.Update(t.Context())
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}

	if got, _ := os.ReadFile(filepath.Join(cfg.App.ClamAVDir, "extra.hdb")); string(got) != "hash:1:name\n" {
		t.Fatalf("ClamAV database = %q", got)
	}

	if v, _ := u.CurrentLMDVersion(); v != "7" {
		t.Fatalf("LMD version = %q, want 7", v)
	}
}

func TestUpdateClamAVNotModifiedKeepsOldFile(t *testing.T) {
	var sawSince atomic.Bool
	var agent atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent.Store(r.Header.Get("User-Agent"))

		if r.Header.Get("If-Modified-Since") != "" {
			sawSince.Store(true)
			w.WriteHeader(http.StatusNotModified)

			return
		}

		io.WriteString(w, "new")
	}))
	t.Cleanup(srv.Close)

	cfg := &config.Config{}
	cfg.App.ClamAVDir = t.TempDir()
	cfg.Updater.ClamAVMirrorURL = srv.URL + "/"
	cfg.Updater.ClamAVDatabases = []string{"daily.cvd"}
	cfg.Updater.RemoteURITimeout = "5s"

	local := filepath.Join(cfg.App.ClamAVDir, "daily.cvd")
	if err := os.WriteFile(local, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	u := NewUpdater(cfg)
	u.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return reply(http.StatusOK, `{"tag_name":"v1.4.2"}`), nil
	})}

	updated, err := u.updateClamAV(t.Context())
	if err != nil || updated {
		t.Fatalf("updated=%v err=%v, want false/nil", updated, err)
	}

	if !sawSince.Load() {
		t.Fatal("If-Modified-Since not sent for an installed database")
	}

	if got := agent.Load().(string); !strings.HasPrefix(got, "ClamAV/1.4.2 ") {
		t.Fatalf("User-Agent = %q, want the freshclam form with the fetched version", got)
	}

	if got, _ := os.ReadFile(local); string(got) != "old" {
		t.Fatalf("file = %q, want old", got)
	}
}

func TestUpdateClamAVReportsEveryBrokenDatabase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad.cvd":
			io.WriteString(w, "<html>not a database</html>")
		case "/ok.hdb":
			io.WriteString(w, "fresh")
		default:
			http.Error(w, "mirror down", http.StatusBadGateway)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := &config.Config{}
	cfg.App.ClamAVDir = filepath.Join(t.TempDir(), "clamav")
	cfg.Updater.ClamAVMirrorURL = srv.URL
	cfg.Updater.ClamAVDatabases = []string{"gone.cvd", "bad.cvd", "ok.hdb"}
	cfg.Updater.RemoteURITimeout = "5s"

	u := NewUpdater(cfg)
	u.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})}

	updated, err := u.updateClamAV(t.Context())
	if !updated {
		t.Fatal("a good database after two bad ones was not installed")
	}

	if err == nil || !strings.Contains(err.Error(), "gone.cvd") || !strings.Contains(err.Error(), "bad.cvd") {
		t.Fatalf("err = %v, want both failing databases named", err)
	}

	if got, _ := os.ReadFile(filepath.Join(cfg.App.ClamAVDir, "ok.hdb")); string(got) != "fresh" {
		t.Fatalf("ok.hdb = %q", got)
	}

	for _, name := range []string{"gone.cvd", "bad.cvd"} {
		if _, err := os.Stat(filepath.Join(cfg.App.ClamAVDir, name)); err == nil {
			t.Errorf("%s installed despite the failure", name)
		}
	}

	if entries, _ := os.ReadDir(cfg.App.ClamAVDir); len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestUpdateClamAVStopsOnCancelledContext(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.ClamAVDir = t.TempDir()
	cfg.Updater.ClamAVDatabases = []string{"daily.cvd"}

	u := NewUpdater(cfg)
	u.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := u.updateClamAV(ctx); !errors.Is(err, ctx.Err()) {
		t.Fatalf("err = %v, want context cancelled", err)
	}
}

func TestUpdateClamAVNeedsAWritableDirectory(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.App.ClamAVDir = filepath.Join(blocker, "clamav")

	if _, err := NewUpdater(cfg).updateClamAV(t.Context()); err == nil {
		t.Fatal("expected an error when the database folder cannot be created")
	}
}

func TestGetClamAVVersion(t *testing.T) {
	for _, c := range []struct {
		name string
		rt   roundTripFunc
		want string
	}{
		{"clamav tag", func(*http.Request) (*http.Response, error) { return reply(200, `{"tag_name":"clamav-1.4.2"}`), nil }, "1.4.2"},
		{"v tag", func(*http.Request) (*http.Response, error) { return reply(200, `{"tag_name":"v1.5.0"}`), nil }, "1.5.0"},
		{"empty tag", func(*http.Request) (*http.Response, error) { return reply(200, `{"tag_name":""}`), nil }, "1.5.2"},
		{"not ok", func(*http.Request) (*http.Response, error) { return reply(403, `rate limited`), nil }, "1.5.2"},
		{"bad json", func(*http.Request) (*http.Response, error) { return reply(200, `<html>`), nil }, "1.5.2"},
		{"transport error", func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }, "1.5.2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := NewUpdater(&config.Config{})
			u.httpClient = &http.Client{Transport: c.rt}

			if got := u.getClamAVVersion(t.Context()); got != c.want {
				t.Fatalf("version = %q, want %q", got, c.want)
			}
		})
	}
}

func TestUpdateCleanRulesInstallsThroughTheExportedEntry(t *testing.T) {
	pack := buildPack(t, []tarEntry{reg("clean/php.inject.n1zb", "sed -i 's/x//' \"$1\"\n")})
	srv, _ := cleanPackServer(t, pack, "", "7")
	cfg := cleanPackConfig(t, srv)

	if err := NewUpdater(cfg).UpdateCleanRules(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(cfg.CleanRulesDir(), "php.inject.n1zb")); err != nil {
		t.Fatalf("rule not installed: %v", err)
	}
}

func TestUpdateCleanRulesWithoutAPackURLDoesNothing(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.SignaturesDir = t.TempDir()

	if err := NewUpdater(cfg).UpdateCleanRules(t.Context()); err != nil {
		t.Fatal(err)
	}

	if entries, _ := os.ReadDir(cfg.App.SignaturesDir); len(entries) != 0 {
		t.Fatalf("created %v without a pack URL", entries)
	}
}

func TestUpdateCleanRulesFailures(t *testing.T) {
	pack := buildPack(t, []tarEntry{reg("clean/a", "x")})

	t.Run("pack missing", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(srv.Close)

		cfg := cleanPackConfig(t, srv)
		if err := NewUpdater(cfg).UpdateCleanRules(t.Context()); err == nil {
			t.Fatal("expected a download error")
		}
	})

	t.Run("sidecar lacks the pack", func(t *testing.T) {
		srv, _ := cleanPackServer(t, pack, strings.Repeat("a", 64)+"  other.tgz\n", "7")
		cfg := cleanPackConfig(t, srv)

		if err := NewUpdater(cfg).UpdateCleanRules(t.Context()); err == nil {
			t.Fatal("expected a checksum error")
		}
	})

	t.Run("pack is not gzip", func(t *testing.T) {
		junk := []byte("junk")
		srv, _ := cleanPackServer(t, junk, "", "7")
		cfg := cleanPackConfig(t, srv)

		if err := NewUpdater(cfg).UpdateCleanRules(t.Context()); err == nil {
			t.Fatal("expected an extraction error")
		}
	})

	t.Run("rules folder cannot be created", func(t *testing.T) {
		srv, _ := cleanPackServer(t, pack, "", "7")
		cfg := cleanPackConfig(t, srv)

		if err := os.WriteFile(filepath.Join(cfg.App.SignaturesDir, "clean"), nil, 0o644); err != nil {
			t.Fatal(err)
		}

		if err := NewUpdater(cfg).UpdateCleanRules(t.Context()); err == nil {
			t.Fatal("expected an error when clean is a file")
		}
	})
}

func TestWriteExtractedFileErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("parent is a file", func(t *testing.T) {
		parent := filepath.Join(dir, "file")
		if err := os.WriteFile(parent, nil, 0o644); err != nil {
			t.Fatal(err)
		}

		if err := writeExtractedFile(filepath.Join(parent, "child"), strings.NewReader("x")); err == nil {
			t.Fatal("expected an error")
		}
	})

	t.Run("target is a folder", func(t *testing.T) {
		target := filepath.Join(dir, "folder")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatal(err)
		}

		if err := writeExtractedFile(target, strings.NewReader("x")); err == nil {
			t.Fatal("a folder was replaced by a file")
		}

		if entries, _ := os.ReadDir(dir); len(entries) != 2 {
			t.Fatalf("temp file left behind: %v", entries)
		}
	})

	t.Run("read fails midway", func(t *testing.T) {
		target := filepath.Join(dir, "partial")
		err := writeExtractedFile(target, io.MultiReader(strings.NewReader("half"), iotest.ErrReader(errors.New("boom"))))

		if err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("err = %v, want the read error", err)
		}

		if _, statErr := os.Stat(target); statErr == nil {
			t.Fatal("a partial file was installed")
		}

		if left, _ := filepath.Glob(filepath.Join(dir, "partial.*")); len(left) != 0 {
			t.Fatalf("temp file left behind: %v", left)
		}
	})
}
