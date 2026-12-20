package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bzip2 of "bzip2 member EVIL payload " x4; the standard library cannot write bzip2.
const bzip2Fixture = "425a6839314159265359d1c4194b0000199f8040001000022401003626d030200050a6991898988155464c9ea03d4f524e0b9924c1041049824c9d163b28a24c945162e41b9f8bb9229c284868e20ca580"

func testLimits(t *testing.T) Limits {
	t.Helper()

	return Limits{
		MaxDepth: 3, MaxEntries: 10000, MaxEntrySize: 50 << 20, MaxTotalSize: 500 << 20,
		MaxRatio: 100, Timeout: time.Minute, MemoryLimit: 1 << 20, TempDir: filepath.Join(t.TempDir(), "tmp"),
	}
}

type seen struct {
	name, content string
}

// walkAll walks data and returns what the visitor saw.
func walkAll(t *testing.T, lim Limits, data []byte) ([]seen, *Session, error) {
	t.Helper()

	var got []seen
	sess := NewSession(lim, int64(len(data)))

	err := sess.Walk(context.Background(), bytes.NewReader(data), int64(len(data)), func(name string, c Content, size int64) bool {
		buf := make([]byte, size)
		c.ReadAt(buf, 0)
		got = append(got, seen{name, string(buf)})

		return false
	})

	return got, sess, err
}

func makeZip(t *testing.T, files map[string]string, order ...string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	names := order
	if names == nil {
		for n := range files {
			names = append(names, n)
		}
	}

	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(files[n]))
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func makeTar(t *testing.T, files map[string]string, order ...string) []byte {
	t.Helper()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	for _, n := range order {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		tw.Write([]byte(files[n]))
	}

	tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	tw.Close()

	return buf.Bytes()
}

func gz(t *testing.T, data []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	w.Close()

	return buf.Bytes()
}

func TestDetectByMagicNotName(t *testing.T) {
	tarHead := make([]byte, 512)
	copy(tarHead[257:], "ustar")

	for name, tc := range map[string]struct {
		head []byte
		kind Kind
		ok   bool
	}{
		"zip":      {[]byte("PK\x03\x04rest"), KindZip, true},
		"gzip":     {[]byte{0x1f, 0x8b, 8}, KindGzip, true},
		"bzip2":    {[]byte("BZh9xxxx"), KindBzip2, true},
		"xz":       {[]byte{0xfd, '7', 'z', 'X', 'Z', 0}, KindXz, true},
		"7z":       {[]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0}, Kind7z, true},
		"rar4":     {[]byte("Rar!\x1a\x07\x00x"), KindRar, true},
		"rar5":     {[]byte("Rar!\x1a\x07\x01\x00"), KindRar, true},
		"tar":      {tarHead, KindTar, true},
		"text":     {[]byte("<?php echo 1;"), 0, false},
		"bzh":      {[]byte("BZhx"), 0, false},
		"empty":    {nil, 0, false},
		"elf":      {[]byte{0x7f, 'E', 'L', 'F'}, 0, false},
		"short PK": {[]byte("PK"), 0, false},
	} {
		if kind, ok := Detect(tc.head); kind != tc.kind || ok != tc.ok {
			t.Errorf("%s: Detect = %v %v, want %v %v", name, kind, ok, tc.kind, tc.ok)
		}
	}
}

func TestWalkZipTarGzipBzip2(t *testing.T) {
	files := map[string]string{"a.php": "<?php evil();", "dir/b.txt": "hello"}
	order := []string{"a.php", "dir/b.txt"}

	bz, _ := hex.DecodeString(bzip2Fixture)

	for name, tc := range map[string]struct {
		data []byte
		want []seen
	}{
		"zip":        {makeZip(t, files, order...), []seen{{"a.php", "<?php evil();"}, {"dir/b.txt", "hello"}}},
		"tar":        {makeTar(t, files, order...), []seen{{"a.php", "<?php evil();"}, {"dir/b.txt", "hello"}}},
		"tar.gz":     {gz(t, makeTar(t, files, order...)), []seen{{"a.php", "<?php evil();"}, {"dir/b.txt", "hello"}}},
		"gz single":  {gz(t, []byte("single file body")), []seen{{"content", "single file body"}}},
		"bz2 single": {bz, []seen{{"content", strings.Repeat("bzip2 member EVIL payload ", 4)}}},
	} {
		got, sess, err := walkAll(t, testLimits(t), tc.data)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}

		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: saw %v, want %v", name, got, tc.want)
		}
		if sess.Stats.Partial {
			t.Errorf("%s: unexpectedly partial: %s", name, sess.Stats.Reason)
		}
	}
}

func TestWalkSkipsLinksDirsAndEncryptedEntries(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("open.txt")
	w.Write([]byte("readable"))
	zw.Create("folder/")

	raw, err := zw.CreateRaw(&zip.FileHeader{Name: "secret.txt", Method: zip.Store, Flags: zipFlagEncrypted, CompressedSize64: 5, UncompressedSize64: 5})
	if err != nil {
		t.Fatal(err)
	}
	raw.Write([]byte("xxxxx"))
	zw.Close()

	got, sess, err := walkAll(t, testLimits(t), buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 || got[0].name != "open.txt" {
		t.Errorf("saw %v, want only open.txt", got)
	}
	if sess.Stats.Encrypted != 1 {
		t.Errorf("encrypted = %d, want 1", sess.Stats.Encrypted)
	}

	tgot, _, _ := walkAll(t, testLimits(t), makeTar(t, map[string]string{"x": "1"}, "x"))
	if len(tgot) != 1 {
		t.Errorf("a tar symlink entry must be skipped, saw %v", tgot)
	}
}

func TestNestedArchivesAreFollowedUpToTheDepthLimit(t *testing.T) {
	inner := makeZip(t, map[string]string{"payload.php": "EVIL"})
	mid := makeZip(t, map[string]string{"inner.zip": string(inner)})
	outer := makeZip(t, map[string]string{"mid.zip": string(mid)})

	got, _, err := walkAll(t, testLimits(t), outer)
	if err != nil {
		t.Fatal(err)
	}

	names := []string{}
	for _, s := range got {
		names = append(names, s.name)
	}

	if want := "mid.zip,mid.zip!/inner.zip,mid.zip!/inner.zip!/payload.php"; strings.Join(names, ",") != want {
		t.Errorf("visited %v, want %s", names, want)
	}

	lim := testLimits(t)
	lim.MaxDepth = 1
	got, sess, _ := walkAll(t, lim, outer)

	for _, s := range got {
		if strings.Contains(s.name, "payload.php") {
			t.Error("walked deeper than MaxDepth")
		}
	}
	if !sess.Stats.Partial || !strings.Contains(sess.Stats.Reason, "nested") {
		t.Errorf("stats = %+v, want a nesting-depth limit", sess.Stats)
	}
}

func TestLimitsStopHostileArchives(t *testing.T) {
	t.Run("compression bomb", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create("zeros.bin")
		chunk := make([]byte, 1<<20)
		for i := 0; i < 64; i++ {
			w.Write(chunk)
		}
		zw.Close()

		lim := testLimits(t)
		lim.MaxEntrySize = 1 << 30
		lim.MemoryLimit = 1 << 20

		got, sess, err := walkAll(t, lim, buf.Bytes())
		if err != nil {
			t.Fatal(err)
		}

		if !sess.Stats.Partial || !strings.Contains(sess.Stats.Reason, "ratio") {
			t.Errorf("stats = %+v, want the ratio limit (archive is %d bytes for 64 MiB)", sess.Stats, buf.Len())
		}
		if sess.total > int64(lim.MaxRatio)*int64(buf.Len())+(2<<20) {
			t.Errorf("read %d bytes, far past the ratio limit", sess.total)
		}
		_ = got
	})

	t.Run("too many entries", func(t *testing.T) {
		files := map[string]string{}
		for i := 0; i < 500; i++ {
			files[fmt.Sprintf("f%03d", i)] = "x"
		}

		lim := testLimits(t)
		lim.MaxEntries = 50

		got, sess, _ := walkAll(t, lim, makeZip(t, files))
		if len(got) > 50 || !sess.Stats.Partial || !strings.Contains(sess.Stats.Reason, "many files") {
			t.Errorf("visited %d, stats %+v", len(got), sess.Stats)
		}
	})

	t.Run("oversized entry is skipped, later ones still scanned", func(t *testing.T) {
		lim := testLimits(t)
		lim.MaxEntrySize = 100

		got, sess, _ := walkAll(t, lim, makeZip(t, map[string]string{"big": strings.Repeat("A", 5000), "small": "ok"}, "big", "small"))
		if len(got) != 1 || got[0].name != "small" || sess.Stats.Skipped != 1 || sess.Stats.Partial {
			t.Errorf("saw %v, stats %+v", got, sess.Stats)
		}
	})

	t.Run("total size", func(t *testing.T) {
		lim := testLimits(t)
		lim.MaxTotalSize = 100

		_, sess, _ := walkAll(t, lim, makeZip(t, map[string]string{"a": strings.Repeat("A", 80), "b": strings.Repeat("B", 80)}, "a", "b"))
		if !sess.Stats.Partial || !strings.Contains(sess.Stats.Reason, "size") {
			t.Errorf("stats = %+v", sess.Stats)
		}
	})

	t.Run("time limit", func(t *testing.T) {
		lim := testLimits(t)
		lim.Timeout = time.Nanosecond

		_, sess, _ := walkAll(t, lim, makeZip(t, map[string]string{"a": "x"}))
		if !sess.Stats.Partial || !strings.Contains(sess.Stats.Reason, "time") {
			t.Errorf("stats = %+v", sess.Stats)
		}
	})
}

func TestLargeEntriesSpillToTempDirAndAreCleanedUp(t *testing.T) {
	lim := testLimits(t)
	lim.MemoryLimit = 10

	content := strings.Repeat("spill-me-", 50)
	var spilled bool

	sess := NewSession(lim, 1000)
	data := makeZip(t, map[string]string{"big.bin": content})

	err := sess.Walk(context.Background(), bytes.NewReader(data), int64(len(data)), func(name string, c Content, size int64) bool {
		if _, ok := c.(*os.File); ok {
			spilled = true
		}

		buf := make([]byte, size)
		if _, err := c.ReadAt(buf, 0); err != nil || string(buf) != content {
			t.Errorf("spilled content wrong: %v", err)
		}

		return false
	})
	if err != nil {
		t.Fatal(err)
	}

	if !spilled {
		t.Error("an entry over the memory limit must spill to disk")
	}

	if entries, _ := os.ReadDir(lim.TempDir); len(entries) != 0 {
		t.Errorf("spill files left behind: %v", entries)
	}
}

func TestEntryNamesAreNeverWrittenToDisk(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	data := makeZip(t, map[string]string{"../../escape.txt": "x", "/abs/path.txt": "y"})

	got, _, err := walkAll(t, testLimits(t), data)
	if err != nil || len(got) != 2 {
		t.Fatalf("saw %v err %v", got, err)
	}

	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("walking an archive created files: %v", entries)
	}
}

func TestVisitorStopEndsTheWalk(t *testing.T) {
	data := makeZip(t, map[string]string{"a": "1", "b": "2", "c": "3"}, "a", "b", "c")
	count := 0

	sess := NewSession(testLimits(t), int64(len(data)))
	err := sess.Walk(context.Background(), bytes.NewReader(data), int64(len(data)), func(string, Content, int64) bool {
		count++
		return count == 2
	})

	if err != nil || count != 2 {
		t.Errorf("count=%d err=%v, want stop after 2", count, err)
	}
}

func TestCorruptArchiveIsAnError(t *testing.T) {
	data := append([]byte("PK\x03\x04"), bytes.Repeat([]byte{0xff}, 100)...)

	if _, _, err := walkAll(t, testLimits(t), data); err == nil {
		t.Error("a damaged zip must report an error")
	}
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
