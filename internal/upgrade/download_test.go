package upgrade

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

// fakeGitHub answers by exact URL; an unknown URL is a 404, so a request to an
// address the code should not use fails loudly.
type fakeGitHub map[string]*http.Response

func (f fakeGitHub) RoundTrip(r *http.Request) (*http.Response, error) {
	if resp, ok := f[r.URL.String()]; ok {
		return resp, nil
	}

	return reply(http.StatusNotFound, nil), nil
}

const (
	releaseURL = "https://api.github.com/repos/acme/fork/releases/latest"
	commitURL  = "https://api.github.com/repos/acme/fork/commits/v1.2.3"
	assetBase  = "https://github.com/acme/fork/releases/download/v1.2.3/"
	assetName  = "lmd-ng_1.2.3_linux_64-bit"
)

func newTestUpgrader(t *testing.T, rt http.RoundTripper) *Upgrader {
	t.Helper()

	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()
	cfg.Updater.ReleaseAPIURL = releaseURL

	u := NewUpgrader(cfg)
	u.httpClient = &http.Client{Transport: rt}
	u.dlClient = &http.Client{Transport: rt}

	return u
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}

		io.WriteString(w, body)
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func TestNewUpgraderTakesTheRepoFromTheReleaseURL(t *testing.T) {
	u := newTestUpgrader(t, nil)

	if u.owner != "acme" || u.repo != "fork" {
		t.Fatalf("repo = %s/%s, want acme/fork", u.owner, u.repo)
	}
}

func TestLatestVersionResolvesTheTagToACommit(t *testing.T) {
	u := newTestUpgrader(t, fakeGitHub{
		releaseURL: reply(200, []byte(`{"tag_name":"v1.2.3","target_commitish":"master"}`)),
		commitURL:  reply(200, []byte(`{"sha":"0123456789abcdef0123456789abcdef01234567"}`)),
	})

	tag, commit, err := u.LatestVersion(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if tag != "v1.2.3" || commit != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("got %q %q", tag, commit)
	}
}

func TestLatestVersionFallsBackToTheBranchWhenTheCommitIsUnknown(t *testing.T) {
	for name, commit := range map[string]*http.Response{
		"commit API error": reply(500, nil),
		"bad JSON":         reply(200, []byte(`<html>`)),
		"empty sha":        reply(200, []byte(`{"sha":""}`)),
	} {
		t.Run(name, func(t *testing.T) {
			u := newTestUpgrader(t, fakeGitHub{
				releaseURL: reply(200, []byte(`{"tag_name":"v1.2.3","target_commitish":"master"}`)),
				commitURL:  commit,
			})

			tag, got, err := u.LatestVersion(t.Context())
			if err != nil || tag != "v1.2.3" || got != "master" {
				t.Fatalf("got %q %q %v, want v1.2.3 master nil", tag, got, err)
			}
		})
	}
}

func TestLatestVersionErrors(t *testing.T) {
	for name, rt := range map[string]http.RoundTripper{
		"status":    fakeGitHub{releaseURL: reply(403, []byte("rate limited"))},
		"bad JSON":  fakeGitHub{releaseURL: reply(200, []byte("<html>"))},
		"empty tag": fakeGitHub{releaseURL: reply(200, []byte(`{"tag_name":""}`))},
		"transport": roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }),
	} {
		t.Run(name, func(t *testing.T) {
			if tag, _, err := newTestUpgrader(t, rt).LatestVersion(t.Context()); err == nil {
				t.Fatalf("got tag %q, want an error", tag)
			}
		})
	}
}

func TestLatestVersionRejectsABadURL(t *testing.T) {
	u := newTestUpgrader(t, nil)
	u.cfg.Updater.ReleaseAPIURL = "http://[::1"

	if _, _, err := u.LatestVersion(t.Context()); err == nil {
		t.Fatal("expected an error for an unparsable URL")
	}
}

func TestResolveTagCommitErrors(t *testing.T) {
	for name, rt := range map[string]http.RoundTripper{
		"transport": roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }),
		"status":    fakeGitHub{commitURL: reply(404, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			if sha, err := newTestUpgrader(t, rt).resolveTagCommit(t.Context(), "v1.2.3"); err == nil {
				t.Fatalf("got %q, want an error", sha)
			}
		})
	}
}

func releaseServer(t *testing.T, zipBytes []byte, checksums string) fakeGitHub {
	t.Helper()

	f := fakeGitHub{}
	if zipBytes != nil {
		f[assetBase+assetName+".zip"] = reply(200, zipBytes)
	}

	if checksums != "" {
		f[assetBase+"checksums.txt"] = reply(200, []byte(checksums))
	}

	return f
}

func TestDownloadReleaseExtractsAndVerifiesTheBinary(t *testing.T) {
	binary := "#!/bin/true\nnew lmd-ng build\n"
	archive := makeZip(t, map[string]string{
		assetName + "/README.md": "docs",
		assetName + "/lmd-ng":    binary,
	})

	checksums := fmt.Sprintf("%s  %s.zip\n%s  %s-binary\n", sum(archive), assetName, sum([]byte(binary)), assetName)
	u := newTestUpgrader(t, releaseServer(t, archive, checksums))

	path, cleanup, err := u.DownloadRelease(t.Context(), "v1.2.3", "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(path); string(got) != binary {
		t.Fatalf("binary = %q", got)
	}

	if info, _ := os.Stat(path); info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("binary not executable: %v", info.Mode())
	}

	cleanup()

	if entries, _ := os.ReadDir(u.cfg.ScanTempDir()); len(entries) != 0 {
		t.Fatalf("temp files left after cleanup: %v", entries)
	}
}

func TestDownloadReleaseWithoutABinaryChecksumStillVerifiesTheArchive(t *testing.T) {
	archive := makeZip(t, map[string]string{"lmd-ng": "bin"})
	u := newTestUpgrader(t, releaseServer(t, archive, fmt.Sprintf("%s  %s.zip\n", sum(archive), assetName)))

	if _, cleanup, err := u.DownloadRelease(t.Context(), "v1.2.3", "linux", "amd64"); err != nil {
		t.Fatal(err)
	} else {
		cleanup()
	}
}

func TestDownloadReleaseRefusesBadDownloads(t *testing.T) {
	archive := makeZip(t, map[string]string{"lmd-ng": "bin"})
	noBinary := makeZip(t, map[string]string{"README.md": "docs"})
	goodSum := fmt.Sprintf("%s  %s.zip\n", sum(archive), assetName)

	for _, c := range []struct {
		name string
		rt   http.RoundTripper
		want string
	}{
		{"archive missing", releaseServer(t, nil, goodSum), "download release"},
		{"checksums missing", releaseServer(t, archive, ""), "checksums.txt"},
		{"asset not listed", releaseServer(t, archive, sum(archive)+"  other.zip\n"), "not found in checksums.txt"},
		{"archive checksum wrong", releaseServer(t, archive, strings.Repeat("0", 64)+"  "+assetName+".zip\n"), "archive checksum verification failed"},
		{"binary checksum wrong", releaseServer(t, archive, goodSum+strings.Repeat("0", 64)+"  "+assetName+"-binary\n"), "extracted binary checksum"},
		{"no binary inside", releaseServer(t, noBinary, fmt.Sprintf("%s  %s.zip\n", sum(noBinary), assetName)), "not found in archive"},
		{"not a zip", releaseServer(t, []byte("junk"), fmt.Sprintf("%s  %s.zip\n", sum([]byte("junk")), assetName)), "extract binary"},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newTestUpgrader(t, c.rt)

			path, _, err := u.DownloadRelease(t.Context(), "v1.2.3", "linux", "amd64")
			if err == nil {
				t.Fatalf("installed %q from a bad download", path)
			}

			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}

			if entries, _ := os.ReadDir(u.cfg.ScanTempDir()); len(entries) != 0 {
				t.Fatalf("temp files left behind: %v", entries)
			}
		})
	}
}

func TestDownloadReleaseNeedsAWritableTempFolder(t *testing.T) {
	u := newTestUpgrader(t, nil)

	if err := os.WriteFile(filepath.Join(u.cfg.App.BasePath, "tmp"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, _, err := u.DownloadRelease(t.Context(), "v1.2.3", "linux", "amd64"); err == nil {
		t.Fatal("expected an error when tmp is a file")
	}
}

func TestExtractBinaryFromZip(t *testing.T) {
	dir := t.TempDir()

	t.Run("windows name", func(t *testing.T) {
		archive := filepath.Join(dir, "win.zip")
		os.WriteFile(archive, makeZip(t, map[string]string{"x/lmd-ng.exe": "MZ"}), 0o600)

		out := t.TempDir()

		path, err := extractBinaryFromZip(archive, out)
		if err != nil || filepath.Base(path) != "lmd-ng.exe" {
			t.Fatalf("path=%q err=%v", path, err)
		}
	})

	t.Run("missing archive", func(t *testing.T) {
		if _, err := extractBinaryFromZip(filepath.Join(dir, "none.zip"), t.TempDir()); err == nil {
			t.Fatal("expected an error")
		}
	})

	t.Run("destination missing", func(t *testing.T) {
		archive := filepath.Join(dir, "ok.zip")
		os.WriteFile(archive, makeZip(t, map[string]string{"lmd-ng": "bin"}), 0o600)

		if _, err := extractBinaryFromZip(archive, filepath.Join(dir, "no-such-dir")); err == nil {
			t.Fatal("expected an error")
		}
	})
}
