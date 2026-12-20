package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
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

// tarBlock is a 512 byte ustar header. archive/tar cannot write the GNU sparse
// records, so the test archives are made by hand.
func tarBlock(name string, size int, typeflag byte) []byte {
	b := make([]byte, 512)

	copy(b, name)
	copy(b[100:], "0000644\x00")
	copy(b[108:], "0000000\x00")
	copy(b[116:], "0000000\x00")
	copy(b[124:], fmt.Sprintf("%011o\x00", size))
	copy(b[136:], fmt.Sprintf("%011o\x00", 0))
	copy(b[148:], "        ")

	b[156] = typeflag

	copy(b[257:], "ustar\x0000")

	sum := 0
	for _, c := range b {
		sum += int(c)
	}

	copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))

	return b
}

func paxRecord(key, value string) string {
	size := len(key) + len(value) + 3
	size += len(strconv.Itoa(size))

	record := strconv.Itoa(size) + " " + key + "=" + value + "\n"
	if len(record) != size {
		record = strconv.Itoa(len(record)) + " " + key + "=" + value + "\n"
	}

	return record
}

func padBlock(b []byte) []byte {
	if rem := len(b) % 512; rem != 0 {
		b = append(b, make([]byte, 512-rem)...)
	}

	return b
}

// sparseTar is a tar of one PAX 1.0 sparse entry that stores five bytes and
// claims to be real bytes long.
func sparseTar(t *testing.T, real int64) []byte {
	t.Helper()

	stored := make([]byte, 512+5)
	copy(stored, "1\n0\n5\n")
	copy(stored[512:], "HELLO")

	records := paxRecord("GNU.sparse.major", "1") + paxRecord("GNU.sparse.minor", "0") +
		paxRecord("GNU.sparse.name", "a.bin") + paxRecord("GNU.sparse.realsize", strconv.FormatInt(real, 10))

	var out []byte

	out = append(out, tarBlock("PaxHeaders/a", len(records), 'x')...)
	out = append(out, padBlock([]byte(records))...)
	out = append(out, tarBlock("GNUSparseFile.0/a.bin", len(stored), '0')...)
	out = append(out, padBlock(stored)...)

	return append(out, make([]byte, 1024)...)
}

func TestSparseEntryInACompressedTarIsChargedForItsHoles(t *testing.T) {
	lim := testLimits(t)
	lim.MemoryLimit = 8 << 20
	lim.MaxTotalSize = 1 << 20

	_, sess, err := walkAll(t, lim, gz(t, sparseTar(t, 8<<20)))
	if err == nil && !sess.Stats.Partial {
		t.Fatal("8 MiB of holes in a few bytes passed a 1 MiB limit")
	}
}

func TestSparseEntryWithinTheLimitsIsStillRead(t *testing.T) {
	lim := testLimits(t)

	got, _, err := walkAll(t, lim, gz(t, sparseTar(t, 4096)))
	if err != nil || len(got) != 1 || !strings.HasPrefix(got[0].content, "HELLO") || len(got[0].content) != 4096 {
		t.Fatalf("saw %d files, err %v; want the entry with its holes", len(got), err)
	}
}
