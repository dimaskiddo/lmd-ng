package archive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"
)

type rarEntry struct {
	name     string
	body     string
	dir      bool
	compInfo uint64
}

func rarVint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}

	return append(out, byte(v))
}

func rarBlock(fields ...[]byte) []byte {
	body := bytes.Join(fields, nil)
	header := append(rarVint(uint64(len(body))), body...)

	out := binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(header))

	return append(out, header...)
}

// rarArchive hand-writes a RAR5 archive of stored entries.
func rarArchive(entries ...rarEntry) []byte {
	out := []byte("Rar!\x1a\x07\x01\x00")
	out = append(out, rarBlock(rarVint(1), rarVint(0), rarVint(0))...)

	for _, e := range entries {
		var fileFlags uint64 = 0x4
		if e.dir {
			fileFlags = 0x1
		}

		fields := [][]byte{rarVint(2)}
		if e.dir {
			fields = append(fields, rarVint(0))
		} else {
			fields = append(fields, rarVint(2), rarVint(uint64(len(e.body))))
		}

		fields = append(fields, rarVint(fileFlags), rarVint(uint64(len(e.body))), rarVint(0x20))
		if !e.dir {
			fields = append(fields, binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(e.body))))
		}

		fields = append(fields, rarVint(e.compInfo), rarVint(1), rarVint(uint64(len(e.name))), []byte(e.name))

		out = append(out, rarBlock(fields...)...)
		out = append(out, e.body...)
	}

	return append(out, rarBlock(rarVint(5), rarVint(0), rarVint(0))...)
}

func TestRarDirectoryEntriesAreSkipped(t *testing.T) {
	data := rarArchive(rarEntry{name: "sub", dir: true}, rarEntry{name: "sub/a.txt", body: "alpha"}, rarEntry{name: "b.txt", body: "beta"})

	got, sess, err := walkAll(t, testLimits(t), data)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 2 || got[0] != (seen{"sub/a.txt", "alpha"}) || got[1] != (seen{"b.txt", "beta"}) {
		t.Fatalf("saw %v", got)
	}

	if sess.Stats.Entries != 2 {
		t.Errorf("Entries = %d, want 2", sess.Stats.Entries)
	}
}

func TestRarSolidEntriesAreAllVisited(t *testing.T) {
	solid := uint64(1 << 6)
	data := rarArchive(rarEntry{name: "a", body: "one", compInfo: solid}, rarEntry{name: "b", body: "two", compInfo: solid})

	got, _, err := walkAll(t, testLimits(t), data)
	if err != nil || len(got) != 2 || got[1] != (seen{"b", "two"}) {
		t.Fatalf("saw %v err %v", got, err)
	}
}

func TestRarDamagedArchiveIsCorrupt(t *testing.T) {
	good := rarArchive(rarEntry{name: "a.txt", body: "alpha payload"})

	badHeaderCRC := bytes.Clone(good)
	badHeaderCRC[8] ^= 0xFF

	for name, data := range map[string][]byte{
		"signature only":     good[:8],
		"truncated main":     good[:12],
		"truncated header":   good[:30],
		"bad main CRC":       badHeaderCRC,
		"signature and junk": append([]byte("Rar!\x1a\x07\x01\x00"), bytes.Repeat([]byte{0xAB}, 40)...),
	} {
		_, _, err := walkAll(t, testLimits(t), data)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v, want ErrCorrupt", name, err)
		}
	}
}

func TestRarTruncatedFileDataIsNotScannedAsComplete(t *testing.T) {
	const body = "alpha payload that is long enough"

	good := rarArchive(rarEntry{name: "a.txt", body: body})
	cut := good[:len(good)-20]

	got, sess, err := walkAll(t, testLimits(t), cut)
	if err == nil && len(got) == 1 && got[0].content == body {
		t.Fatal("a truncated archive was read as if complete")
	}

	if err != nil && !errors.Is(err, ErrCorrupt) {
		t.Errorf("err = %v, want ErrCorrupt", err)
	}

	if err == nil && len(got) == 0 && sess.Stats.Skipped == 0 {
		t.Error("a truncated entry vanished without being counted as skipped")
	}
}

func TestRarHugeDictionaryIsALimitNotACrash(t *testing.T) {
	// Method 3, solid so the decoder does not shrink the window to the file size,
	// with a dictionary of 128 KiB << 15 (4 GiB).
	compInfo := uint64(1<<6 | 3<<7 | 15<<10)

	data := rarArchive(rarEntry{name: "a.txt", body: "packed", compInfo: compInfo})

	_, sess, err := walkAll(t, testLimits(t), data)
	if err != nil {
		t.Fatalf("a limit must not surface as an error: %v", err)
	}

	if !sess.Stats.Partial || sess.Stats.Reason != "decoder dictionary too large" {
		t.Errorf("stats %+v, want Partial with the dictionary reason", sess.Stats)
	}
}

func TestRarCancelStopsBetweenEntries(t *testing.T) {
	data := rarArchive(rarEntry{name: "a", body: "one"}, rarEntry{name: "b", body: "two"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var names []string
	sess := NewSession(testLimits(t), int64(len(data)))

	err := sess.Walk(ctx, bytes.NewReader(data), int64(len(data)), func(name string, _ Content, _ int64) bool {
		names = append(names, name)
		cancel()

		return false
	})

	if !errors.Is(err, context.Canceled) || len(names) != 1 {
		t.Errorf("err %v, visited %v; want context.Canceled after one entry", err, names)
	}
}

func TestRarVisitorCanStopTheWalk(t *testing.T) {
	data := rarArchive(rarEntry{name: "a", body: "one"}, rarEntry{name: "b", body: "two"})

	var n int
	sess := NewSession(testLimits(t), int64(len(data)))

	err := sess.Walk(context.Background(), bytes.NewReader(data), int64(len(data)), func(string, Content, int64) bool {
		n++
		return true
	})

	if err != nil || n != 1 {
		t.Errorf("err %v, visited %d; want nil and 1", err, n)
	}
}

func TestLimitErrorMessage(t *testing.T) {
	if got := (&limitError{"too many entries"}).Error(); got != "archive limit reached: too many entries" {
		t.Errorf("Error() = %q", got)
	}
}

func TestWalkRejectsDamagedOrUnknownContainers(t *testing.T) {
	for name, data := range map[string][]byte{
		"unknown":       []byte("plain text, not an archive at all"),
		"gzip header":   {0x1f, 0x8b, 0x08},
		"xz header":     {0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00},
		"7z header":     {'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04, 0, 0, 0, 0},
		"bzip2 garbage": append([]byte("BZh9"), bytes.Repeat([]byte{0xAA}, 64)...),
	} {
		_, _, err := walkAll(t, testLimits(t), data)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v, want ErrCorrupt", name, err)
		}
	}
}
