package scanner

import (
	"bytes"
	"context"
	"testing"
)

func hexScannerFor(t *testing.T, name, pattern string) *hexScanner {
	t.Helper()

	sig, err := compileHexSignature(pattern, name)
	if err != nil {
		t.Fatalf("compile %q: %v", pattern, err)
	}

	return &hexScanner{signatures: []hexSignatureEntry{*sig}}
}

func hexHits(s *hexScanner, content []byte) int {
	return len(s.Check(context.Background(), content, "/f"))
}

func TestHexWildcardLeadingOffsets(t *testing.T) {
	// Pattern ?? AA BB ?? CC: the segments after the first must be checked
	// relative to the pattern start, not the first static byte.
	s := hexScannerFor(t, "Sig.Lead", "??AABB??CC")

	if hexHits(s, []byte{0x00, 0xAA, 0xBB, 0x11, 0xCC}) != 1 {
		t.Error("pattern must match its exact layout")
	}
	if hexHits(s, []byte{0xAA, 0xBB, 0x11, 0xCC}) != 0 {
		t.Error("leading ?? needs a byte before AA; matching without one is a false positive")
	}
	if hexHits(s, []byte{0x00, 0xAA, 0xBB, 0xCC}) != 0 {
		t.Error("CC at the wrong distance must not match")
	}
	if hexHits(s, []byte("zz\x00\xAA\xBB\x11\xCCzz")) != 1 {
		t.Error("match must be found at a non-zero offset")
	}
}

func TestHexWildcardTrailingNeedsRoom(t *testing.T) {
	s := hexScannerFor(t, "Sig.Trail", "AABBCCDD??")

	if hexHits(s, []byte{0xAA, 0xBB, 0xCC, 0xDD}) != 0 {
		t.Error("trailing ?? needs a byte after DD")
	}
	if hexHits(s, []byte{0xAA, 0xBB, 0xCC, 0xDD, 0x01}) != 1 {
		t.Error("trailing ?? must match any byte")
	}
}

func TestHexMatchesNativeExecutables(t *testing.T) {
	s := hexScannerFor(t, "{HEX}php.shell.1", "DEADBEEF")

	elf := append([]byte{0x7F, 'E', 'L', 'F', 2, 1, 1, 0}, 0xDE, 0xAD, 0xBE, 0xEF)
	if hexHits(s, elf) != 1 {
		t.Error("HEX signatures apply to every file type, ELF included")
	}
}

func TestHexCheckReturnsFirstMatchOnly(t *testing.T) {
	s := &hexScanner{}
	for _, n := range []string{"A", "B", "C"} {
		sig, _ := compileHexSignature("DEADBEEF", n)
		s.signatures = append(s.signatures, *sig)
	}

	got := s.Check(context.Background(), bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, 4), "/f")
	if len(got) != 1 || got[0] != "A" {
		t.Fatalf("got %v, want only the first match [A]", got)
	}
}

func TestHexLoadRejectsAllWildcardAndShort(t *testing.T) {
	if _, err := compileHexSignature("????????", "x"); err == nil {
		t.Error("all-wildcard pattern must be rejected")
	}
	if _, err := compileHexSignature("AA?", "x"); err == nil {
		t.Error("odd-length pattern must be rejected")
	}
}
