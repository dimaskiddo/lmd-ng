package updater

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

type tarEntry struct {
	hdr  tar.Header
	body string
}

func writeArchive(t *testing.T, path string, entries []tarEntry) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	for _, e := range entries {
		h := e.hdr
		h.Size = int64(len(e.body))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}

	tw.Close()
	gz.Close()
}

func newExtractUpdater(root string) *Updater {
	cfg := &config.Config{}
	cfg.App.SignaturesDir = filepath.Join(root, "sigs")
	return &Updater{cfg: cfg}
}

func TestExtractTarGzIgnoresLinkEntries(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim")
	if err := os.WriteFile(victim, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(root, "pack.tgz")
	writeArchive(t, archive, []tarEntry{
		{hdr: tar.Header{Name: "sigs/rfxn.hdb.tmp", Typeflag: tar.TypeSymlink, Linkname: victim}},
		{hdr: tar.Header{Name: "sigs/rfxn.ndb.tmp", Typeflag: tar.TypeLink, Linkname: victim}},
		{hdr: tar.Header{Name: "sigs/rfxn.hdb", Typeflag: tar.TypeReg, Mode: 0o644}, body: "attacker bytes"},
	})

	dest := filepath.Join(root, "out")
	if err := newExtractUpdater(root).extractTarGz(archive, dest); err != nil {
		t.Fatalf("extract: %v", err)
	}

	if got, _ := os.ReadFile(victim); string(got) != "do not touch" {
		t.Fatalf("victim overwritten through archive link entry: %q", got)
	}

	if got, err := os.ReadFile(filepath.Join(dest, "rfxn", "rfxn.hdb")); err != nil || string(got) != "attacker bytes" {
		t.Fatalf("regular entry not extracted: %q, %v", got, err)
	}
}

func TestExtractTarGzLeavesNoTempFiles(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "pack.tgz")
	writeArchive(t, archive, []tarEntry{
		{hdr: tar.Header{Name: "sigs/md5v2.dat", Typeflag: tar.TypeReg, Mode: 0o600}, body: "abc"},
	})

	dest := filepath.Join(root, "out")
	if err := newExtractUpdater(root).extractTarGz(archive, dest); err != nil {
		t.Fatal(err)
	}

	entries, _ := os.ReadDir(filepath.Join(dest, "dat"))
	if len(entries) != 1 || entries[0].Name() != "md5v2.dat" {
		t.Fatalf("unexpected files: %v", entries)
	}

	if info, _ := entries[0].Info(); info.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, want fixed 0644 regardless of archive mode", info.Mode().Perm())
	}
}
