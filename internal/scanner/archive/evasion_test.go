package archive

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io/fs"
	"strings"
	"testing"
)

// zipWith writes one stored entry whose header the test controls.
func zipWith(t *testing.T, h *zip.FileHeader, body string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func TestZipEntryIsScannedWhateverItsModeBitsClaim(t *testing.T) {
	for name, mode := range map[string]fs.FileMode{
		"dir bit":     fs.ModeDir | 0o755,
		"symlink bit": fs.ModeSymlink | 0o777,
	} {
		h := &zip.FileHeader{Name: "shell.php", Method: zip.Store}
		h.SetMode(mode)

		got, _, err := walkAll(t, testLimits(t), zipWith(t, h, "EVIL"))
		if err != nil || len(got) != 1 || got[0].content != "EVIL" {
			t.Errorf("%s: saw %v err %v, want the entry", name, got, err)
		}
	}
}

func TestZipEntryWithFalseDeclaredSizeIsScanned(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	body := []byte("EVIL payload")
	w, err := zw.CreateRaw(&zip.FileHeader{Name: "a.php", Method: zip.Store, CRC32: crc32.ChecksumIEEE(body), CompressedSize64: uint64(len(body)), UncompressedSize64: 4 << 30})
	if err != nil {
		t.Fatal(err)
	}

	w.Write(body)
	zw.Close()

	got, _, _ := walkAll(t, testLimits(t), buf.Bytes())
	if len(got) != 1 || got[0].content != string(body) {
		t.Fatalf("saw %v, want the entry despite its 4 GiB size claim", got)
	}
}

func TestZipAppendedToAnotherFileIsOpened(t *testing.T) {
	data := append([]byte("GIF89a\x01\x00\x01\x00"), makeZip(t, map[string]string{"s.php": "EVIL"})...)

	got, _, err := walkAll(t, testLimits(t), data)
	if err != nil || len(got) != 1 || got[0].content != "EVIL" {
		t.Fatalf("saw %v err %v, want the zip behind the image", got, err)
	}
}

func TestPlainFileIsNotTakenForAZip(t *testing.T) {
	data := []byte(strings.Repeat("just text ", 100))

	if _, ok := Identify(bytes.NewReader(data), int64(len(data))); ok {
		t.Fatal("plain text identified as an archive")
	}
}

// xzWithDictionary is a stream whose first block asks for the dictionary size
// the LZMA2 property byte encodes; the decoder refuses it before any data.
func xzWithDictionary(prop byte) []byte {
	le := binary.LittleEndian

	stream := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x01, 0, 0, 0, 0}
	le.PutUint32(stream[8:], crc32.ChecksumIEEE(stream[6:8]))

	block := []byte{0x02, 0x00, 0x21, 0x01, prop, 0, 0, 0, 0, 0, 0, 0}
	le.PutUint32(block[8:], crc32.ChecksumIEEE(block[:8]))

	return append(stream, block...)
}

func TestXzWithHugeDictionaryIsReportedNotHidden(t *testing.T) {
	_, sess, _ := walkAll(t, testLimits(t), xzWithDictionary(31)) // 192 MiB

	if !sess.Stats.Partial || !strings.Contains(sess.Stats.Reason, "dictionary") {
		t.Fatalf("stats = %+v, want a partial walk that names the dictionary", sess.Stats)
	}
}
