package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSevenzipCodecsRefuseHugeDictionaries(t *testing.T) {
	in := []io.ReadCloser{io.NopCloser(strings.NewReader(""))}

	if _, err := newLZMA2Reader([]byte{40}, 0, in); err != errDictionaryTooLarge {
		t.Errorf("lzma2 with a 4 GiB dictionary: err = %v", err)
	}

	if _, err := newLZMAReader([]byte{0x5d, 0xff, 0xff, 0xff, 0x7f}, 0, in); err != errDictionaryTooLarge {
		t.Errorf("lzma with a 2 GiB dictionary: err = %v", err)
	}

	if _, err := newLZMA2Reader([]byte{18}, 0, in); err == errDictionaryTooLarge {
		t.Error("a 2 MiB dictionary must be accepted")
	}
}

func TestEntryWithBadChecksumIsStillScanned(t *testing.T) {
	var buf bytes.Buffer

	zw := zip.NewWriter(&buf)
	body := []byte("EVIL payload that runs although the CRC is wrong")

	w, err := zw.CreateRaw(&zip.FileHeader{Name: "a.jar", Method: zip.Store, CRC32: 0xdeadbeef, CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(body))})
	if err != nil {
		t.Fatal(err)
	}

	w.Write(body)
	zw.Close()

	got, _, err := walkAll(t, testLimits(t), buf.Bytes())
	if err != nil || len(got) != 1 || got[0].content != string(body) {
		t.Fatalf("saw %v err %v, want the entry despite its checksum", got, err)
	}
}

func TestGzipWithTrailingBytesIsStillScanned(t *testing.T) {
	data := append(gz(t, []byte("EVIL in a gzip")), []byte("trailing junk")...)

	got, _, err := walkAll(t, testLimits(t), data)
	if err != nil || len(got) != 1 || got[0].content != "EVIL in a gzip" {
		t.Fatalf("saw %v err %v, want the member before the junk", got, err)
	}
}

func TestCompressedStreamsAreChargedToTheLimitsOnce(t *testing.T) {
	lim := testLimits(t)
	lim.MemoryLimit = 8 << 20

	payload := make([]byte, 600<<10)
	for i := range payload {
		payload[i] = byte(i*131 + i>>8)
	}

	lim.MaxTotalSize = 1 << 20

	data := gz(t, makeTar(t, map[string]string{"a.bin": string(payload)}, "a.bin"))

	got, sess, err := walkAll(t, lim, data)
	if err != nil || len(got) != 1 || sess.Stats.Partial {
		t.Fatalf("saw %d files, partial=%v (%s) err %v: bytes were charged twice", len(got), sess.Stats.Partial, sess.Stats.Reason, err)
	}
}

func TestDrainCountsSkippedBytesAgainstTheLimits(t *testing.T) {
	lim := testLimits(t)
	lim.MaxTotalSize = 1 << 20

	sess := NewSession(lim, 1)

	err := sess.drain(context.Background(), io.LimitReader(zeroReader{}, 10<<20))
	if !isLimit(err) {
		t.Fatalf("err = %v, want a limit error for 10 MiB of skipped data", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { return len(p), nil }

func TestSpillFailureSkipsTheEntryWithoutFailingTheWalk(t *testing.T) {
	lim := testLimits(t)
	lim.MemoryLimit = 4

	blocker := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocker, nil, 0o644)
	lim.TempDir = filepath.Join(blocker, "tmp") // a folder cannot be made under a file

	got, sess, err := walkAll(t, lim, makeZip(t, map[string]string{"big.bin": strings.Repeat("x", 100)}))
	if err != nil || len(got) != 0 || sess.Stats.Skipped != 1 {
		t.Fatalf("saw %v skipped %d err %v", got, sess.Stats.Skipped, err)
	}
}

func TestSpillFileIsRemovedWhenTheVisitorPanics(t *testing.T) {
	lim := testLimits(t)
	lim.MemoryLimit = 4

	data := makeZip(t, map[string]string{"big.bin": strings.Repeat("x", 100)})

	func() {
		defer func() { recover() }()

		NewSession(lim, int64(len(data))).Walk(context.Background(), bytes.NewReader(data), int64(len(data)), func(string, Content, int64) bool {
			panic("decoder bug")
		})
	}()

	if entries, _ := os.ReadDir(lim.TempDir); len(entries) != 0 {
		t.Errorf("spill files left behind after a panic: %v", entries)
	}
}
