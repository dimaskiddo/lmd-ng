package clamav

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// writeCVD writes a CVD/CLD container holding one .hdb entry.
func writeCVD(t *testing.T, dir, name string, version int, hdb string) {
	t.Helper()

	var payload bytes.Buffer
	gz := gzip.NewWriter(&payload)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "x.hdb", Mode: 0o644, Size: int64(len(hdb))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(hdb)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	header := fmt.Sprintf("ClamAV-VDB:01 Jan 2026 00-00 +0000:%d:1:90:md5:dsig:builder:1767225600", version)
	data := append([]byte(header), bytes.Repeat([]byte{0}, 512-len(header))...)
	data = append(data, payload.Bytes()...)

	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	md5Old = "11111111111111111111111111111111"
	md5New = "22222222222222222222222222222222"
)

func TestLoadFromDirectoryPrefersNewerContainer(t *testing.T) {
	for _, tc := range []struct {
		name               string
		cvdVer, cldVer     int
		wantHash, wantMiss string
	}{
		{"cld newer", 10, 11, md5New, md5Old},
		{"cvd newer", 12, 11, md5Old, md5New},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeCVD(t, dir, "daily.cvd", tc.cvdVer, md5Old+":10:Old.Sig\n")
			writeCVD(t, dir, "daily.cld", tc.cldVer, md5New+":10:New.Sig\n")

			db, err := LoadFromDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}

			if _, ok := db.HDB.LookupMD5(tc.wantHash, 10); !ok {
				t.Errorf("signature %s from the newer container missing", tc.wantHash)
			}
			if _, ok := db.HDB.LookupMD5(tc.wantMiss, 10); ok {
				t.Errorf("signature %s from the older container was loaded too", tc.wantMiss)
			}
		})
	}
}

func TestLoadFromDirectoryFallsBackWhenNewestIsCorrupt(t *testing.T) {
	dir := t.TempDir()
	writeCVD(t, dir, "daily.cvd", 10, md5Old+":10:Old.Sig\n")

	header := "ClamAV-VDB:01 Jan 2026 00-00 +0000:99:1:90:md5:dsig:builder:1"
	corrupt := append([]byte(header), bytes.Repeat([]byte{0}, 512-len(header))...)
	corrupt = append(corrupt, []byte("not an archive")...)
	if err := os.WriteFile(filepath.Join(dir, "daily.cld"), corrupt, 0o644); err != nil {
		t.Fatal(err)
	}

	db, err := LoadFromDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := db.HDB.LookupMD5(md5Old, 10); !ok {
		t.Error("older valid container not used after newest failed")
	}
}

func TestReadCVDHeader(t *testing.T) {
	dir := t.TempDir()
	writeCVD(t, dir, "main.cvd", 62, md5Old+":10:Sig\n")

	hdr, err := ReadCVDHeader(filepath.Join(dir, "main.cvd"))
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Version != 62 {
		t.Errorf("version = %d, want 62", hdr.Version)
	}

	if _, err := ReadCVDHeader(filepath.Join(dir, "missing.cvd")); err == nil {
		t.Error("expected error for missing file")
	}
}
