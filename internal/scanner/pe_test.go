package scanner

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"
)

type testSection struct {
	name                 string
	virtualSize, rawSize uint32
	rawOffset            uint32
}

// buildPE assembles a minimal PE image: DOS header, PE signature, COFF header
// (no optional header), section headers, then data padded to dataSize.
func buildPE(lfanew uint32, sections []testSection, data []byte) []byte {
	var b bytes.Buffer

	dos := make([]byte, lfanew)
	dos[0], dos[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(dos[0x3C:], lfanew)
	b.Write(dos)

	b.WriteString("PE\x00\x00")

	coff := make([]byte, 20)
	binary.LittleEndian.PutUint16(coff[2:], uint16(len(sections)))
	b.Write(coff)

	for _, s := range sections {
		h := make([]byte, 40)
		copy(h, s.name)
		binary.LittleEndian.PutUint32(h[8:], s.virtualSize)
		binary.LittleEndian.PutUint32(h[16:], s.rawSize)
		binary.LittleEndian.PutUint32(h[20:], s.rawOffset)
		b.Write(h)
	}

	b.Write(data)
	return b.Bytes()
}

func TestParsePESectionsHashesValidSection(t *testing.T) {
	payload := bytes.Repeat([]byte("section-data"), 10)
	headerLen := 64 + 4 + 20 + 40
	pe := buildPE(64, []testSection{{name: ".text", rawSize: uint32(len(payload)), rawOffset: uint32(headerLen)}}, payload)

	sections, err := ParsePESections(context.Background(), bytes.NewReader(pe))
	if err != nil {
		t.Fatal(err)
	}

	sum := md5.Sum(payload)
	if len(sections) != 1 || sections[0].MD5 != hex.EncodeToString(sum[:]) {
		t.Fatalf("section hash wrong: %+v", sections)
	}
}

func TestParsePESectionsAcceptsLargeDOSStub(t *testing.T) {
	payload := []byte("0123456789abcdef")
	lfanew := uint32(4096)
	headerLen := int(lfanew) + 4 + 20 + 40
	pe := buildPE(lfanew, []testSection{{name: ".text", rawSize: uint32(len(payload)), rawOffset: uint32(headerLen)}}, payload)

	sections, err := ParsePESections(context.Background(), bytes.NewReader(pe))
	if err != nil || len(sections) != 1 || sections[0].MD5 == "" {
		t.Fatalf("PE with e_lfanew=4096 is valid: sections=%+v err=%v", sections, err)
	}
}

func TestParsePESectionsSkipsSectionPastEndOfFile(t *testing.T) {
	pe := buildPE(64, []testSection{{name: ".bad", rawSize: 0xFFFFFFFF, rawOffset: 1}}, []byte("tiny"))

	sections, err := ParsePESections(context.Background(), bytes.NewReader(pe))
	if err != nil {
		t.Fatal(err)
	}
	if len(sections) != 1 || sections[0].MD5 != "" {
		t.Fatalf("section extending past EOF must not be hashed: %+v", sections)
	}
}

func TestParsePESectionsBoundsOverlappingSections(t *testing.T) {
	// 96 sections that each claim the whole file would hash it 96 times.
	data := bytes.Repeat([]byte{0xAB}, 4<<20)
	headerLen := 64 + 4 + 20 + 96*40

	secs := make([]testSection, 96)
	for i := range secs {
		secs[i] = testSection{name: ".ov", rawSize: uint32(len(data)), rawOffset: uint32(headerLen)}
	}
	pe := buildPE(64, secs, data)

	start := time.Now()
	sections, err := ParsePESections(context.Background(), bytes.NewReader(pe))
	if err != nil {
		t.Fatal(err)
	}

	hashed := 0
	for _, s := range sections {
		if s.MD5 != "" {
			hashed++
		}
	}

	if hashed > 1 {
		t.Fatalf("%d overlapping sections hashed; total hashed bytes must stay within the file size", hashed)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("overlapping sections took %v", time.Since(start))
	}
}

func TestParsePESectionsSkipsHugeZeroSection(t *testing.T) {
	pe := buildPE(64, []testSection{{name: ".bss", virtualSize: 1 << 30}}, nil)

	start := time.Now()
	sections, err := ParsePESections(context.Background(), bytes.NewReader(pe))
	if err != nil {
		t.Fatal(err)
	}

	if sections[0].MD5 != "" {
		t.Fatal("a 1 GiB zero section must not be hashed")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("huge zero section took %v", time.Since(start))
	}
}

func TestParsePESectionsHashesSmallZeroSection(t *testing.T) {
	pe := buildPE(64, []testSection{{name: ".bss", virtualSize: 4096}}, nil)

	sections, err := ParsePESections(context.Background(), bytes.NewReader(pe))
	if err != nil {
		t.Fatal(err)
	}

	sum := md5.Sum(make([]byte, 4096))
	if sections[0].MD5 != hex.EncodeToString(sum[:]) {
		t.Fatalf("zero section hash wrong: %q", sections[0].MD5)
	}
}

func TestParsePESectionsHonorsCancellation(t *testing.T) {
	pe := buildPE(64, []testSection{{name: ".bss", virtualSize: 8 << 20}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := ParsePESections(ctx, bytes.NewReader(pe)); err == nil {
		t.Fatal("expected context error")
	}
}
