package clamav

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCVD writes a CVD/CLD container holding one .hdb entry.
func writeCVD(t *testing.T, dir, name string, version int, hdb string) {
	t.Helper()
	writeCVDFiles(t, dir, name, version, map[string]string{"x.hdb": hdb})
}

// writeCVDFiles writes a CVD/CLD container holding the given files.
func writeCVDFiles(t *testing.T, dir, name string, version int, files map[string]string) {
	t.Helper()

	var payload bytes.Buffer
	gz := gzip.NewWriter(&payload)
	tw := tar.NewWriter(gz)
	for fname, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: fname, Mode: 0o644, Size: int64(len(body))}); err != nil {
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

	sum := md5.Sum(payload.Bytes())
	header := fmt.Sprintf("ClamAV-VDB:01 Jan 2026 00-00 +0000:%d:1:90:%x:%s:builder:1767225600", version, sum, signMD5(t, fmt.Sprintf("%x", sum)))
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

func TestFalsePositiveListClearsTheFileAndIgnoreListDropsSignatures(t *testing.T) {
	const (
		md5FP     = "33333333333333333333333333333333"
		md5Ignore = "44444444444444444444444444444444"
		md5Keep   = "55555555555555555555555555555555"
		sha1FP    = "6666666666666666666666666666666666666666"
	)

	dir := t.TempDir()
	writeCVDFiles(t, dir, "daily.cvd", 1, map[string]string{
		"daily.hdb":  md5FP + ":10:Win.Trojan.FalseHit\n" + md5Ignore + ":10:Win.Trojan.Noisy\n" + md5Keep + ":10:Win.Trojan.Real\n",
		"daily.ndb":  "Win.Trojan.Noisy:0:*:aabbccddeeff0011\nWin.Trojan.RealBody:0:*:1122334455667788\n",
		"daily.fp":   md5FP + ":10:Win.Trojan.FalseHit\n",
		"daily.sfp":  sha1FP + ":10:Win.Trojan.Sha1FalseHit\n",
		"daily.ign2": "# comment\nWin.Trojan.Noisy\n",
	})

	db, err := LoadFromDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := db.HDB.LookupMD5(md5Ignore, 10); ok {
		t.Error("signature on the .ign2 list must be dropped")
	}

	if _, ok := db.HDB.LookupMD5(md5Keep, 10); !ok {
		t.Error("an unrelated signature was removed")
	}

	if db.NDB.TotalCount() != 1 || db.NDB.Signatures[0].Name != "Win.Trojan.RealBody" {
		t.Errorf("NDB signatures after ignore list: %+v", db.NDB.Signatures)
	}

	if db.FPEntries != 2 || db.IgnoredRemoved != 2 {
		t.Errorf("counters: fp=%d ignored=%d, want 2 and 2", db.FPEntries, db.IgnoredRemoved)
	}

	if !db.IsFalsePositive(md5FP, "", "", 10) || !db.IsFalsePositive("", sha1FP, "", 10) {
		t.Error("files on the .fp and .sfp lists must be cleared, whichever signature type matched them")
	}

	if db.IsFalsePositive(md5FP, "", "", 99) || db.IsFalsePositive(md5Keep, "", "", 10) || db.IsFalsePositive("", "", "", 10) {
		t.Error("a different size or an unlisted hash must not be cleared")
	}

	if md5On, sha1On, sha256On := db.FalsePositiveHashes(); !md5On || !sha1On || sha256On {
		t.Errorf("hash kinds = %v %v %v", md5On, sha1On, sha256On)
	}
}

func TestFalsePositiveWithWildcardSizeClearsAnySize(t *testing.T) {
	db := NewClamAVSignatureDB()
	if err := db.loadFalsePositives(strings.NewReader(md5Old+":*:Wild:73\n"), "t"); err != nil {
		t.Fatal(err)
	}

	if !db.IsFalsePositive(md5Old, "", "", 12345) {
		t.Error("a wildcard size must clear any size")
	}
}

func TestIgnoreListFieldsAreToldApartByCount(t *testing.T) {
	db := NewClamAVSignatureDB()

	lines := "daily.ndb:12:Win.Old.Name\nWin.Plain\nWin.WithDigest:0123456789abcdef0123456789abcdef\n# comment\n"
	if err := db.loadIgnored(strings.NewReader(lines), "t"); err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"Win.Old.Name", "Win.Plain", "Win.WithDigest"} {
		if _, ok := db.ignored[want]; !ok {
			t.Errorf("%q not ignored: %v", want, db.ignored)
		}
	}

	if _, ok := db.ignored["daily.ndb"]; ok || len(db.ignored) != 3 {
		t.Errorf("a database name was taken for a signature name: %v", db.ignored)
	}
}

func TestWildcardSizeHashLinesKeepTheirFunctionalityLevelOutOfTheName(t *testing.T) {
	s := NewHDBStore()
	lines := md5Old + ":*:Win.Wild:73\n" + md5New + ":10:Win.Future:9999\n" + "77777777777777777777777777777777:10:Win.Old:1:2\n"

	if err := s.LoadHDB(strings.NewReader(lines), "t"); err != nil {
		t.Fatal(err)
	}

	if e, ok := s.LookupMD5(md5Old, 5); !ok || e.Name != "Win.Wild" {
		t.Errorf("entry = %+v %v, want the name without ':73'", e, ok)
	}

	if _, ok := s.LookupMD5(md5New, 10); ok {
		t.Error("a signature needing a newer functionality level than ours must not load")
	}

	if _, ok := s.LookupMD5("77777777777777777777777777777777", 10); ok {
		t.Error("a signature whose MaxFL is below ours must not load")
	}
}

func TestDamagedCVDIsRefusedBeforeAnythingIsLoaded(t *testing.T) {
	dir := t.TempDir()
	writeCVD(t, dir, "daily.cld", 5, md5Old+":10:Old.Sig\n")
	writeCVD(t, dir, "daily.cvd", 9, md5New+":10:New.Sig\n")

	path := filepath.Join(dir, "daily.cvd")

	data, _ := os.ReadFile(path)
	data[len(data)-3] ^= 0xff // a flipped byte near the end, as in a damaged download
	os.WriteFile(path, data, 0o644)

	db, err := LoadFromDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := db.HDB.LookupMD5(md5New, 10); ok {
		t.Error("a damaged container was partly loaded")
	}

	if _, ok := db.HDB.LookupMD5(md5Old, 10); !ok {
		t.Error("the older, intact container must be used instead")
	}

	if _, ok := db.CVDVersions["daily.cvd"]; ok {
		t.Error("the damaged container is listed as loaded")
	}

	if err := VerifyCVD(path, true); err == nil {
		t.Error("VerifyCVD accepted a payload that does not match its header")
	}

	if err := VerifyCVD(filepath.Join(dir, "daily.cld"), true); err != nil {
		t.Errorf("an intact container failed verification: %v", err)
	}
}

func TestWithoutNDBLeavesBodySignaturesOut(t *testing.T) {
	dir := t.TempDir()
	writeCVDFiles(t, dir, "daily.cvd", 1, map[string]string{
		"daily.ndb": "Win.Body:0:*:1122334455667788\n",
		"daily.hdb": md5Old + ":10:Win.Hash\n",
	})

	db, err := LoadFromDirectory(dir, WithoutNDB())
	if err != nil {
		t.Fatal(err)
	}

	if db.NDB.TotalCount() != 0 || db.HDB.TotalCount() != 1 {
		t.Errorf("ndb %d hdb %d, want 0 and 1", db.NDB.TotalCount(), db.HDB.TotalCount())
	}
}

func TestNDBSignaturesOutsideOurFunctionalityLevelAreNotLoaded(t *testing.T) {
	s := NewNDBStore()
	s.LoadNDB(strings.NewReader("Future:0:*:1122334455667788:9999\nPast:0:*:1122334455667788:1:2\nFine:0:*:1122334455667788:10\n"), "t")

	if s.TotalCount() != 1 || s.Signatures[0].Name != "Fine" {
		t.Errorf("signatures = %+v", s.Signatures)
	}
}

func TestNDBCountsWeakSignaturesItDrops(t *testing.T) {
	s := NewNDBStore()
	s.LoadNDB(strings.NewReader("Weak:0:*:aabbccdd\nStrong:0:*:aabbccddeeff0011\n"), "t")

	if s.TotalCount() != 1 || s.SkippedWeak != 1 {
		t.Errorf("loaded %d skipped-weak %d, want 1 and 1", s.TotalCount(), s.SkippedWeak)
	}
}
