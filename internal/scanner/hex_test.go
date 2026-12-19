package scanner

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"slices"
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

func TestHexIndexGivesTheSameFirstMatchAsRunningEverySignature(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	indexed, plain := &hexScanner{}, &hexScanner{}

	var literals [][]byte

	for i := 0; i < 300; i++ {
		lit := make([]byte, 8+rng.Intn(8))
		rng.Read(lit)
		literals = append(literals, lit)

		pattern := fmt.Sprintf("%X", lit)
		if i%3 == 1 {
			pattern = pattern[:6] + "??" + pattern[8:]
		}

		sig, err := compileHexSignature(pattern, fmt.Sprintf("Sig.%d", i))
		if err != nil {
			t.Fatal(err)
		}

		indexed.signatures = append(indexed.signatures, *sig)
		plain.signatures = append(plain.signatures, *sig)
	}

	indexed.buildIndex()

	hits := 0

	for trial := 0; trial < 60; trial++ {
		content := make([]byte, 8192)
		rng.Read(content)

		for k := 0; k < rng.Intn(4); k++ {
			lit := literals[rng.Intn(len(literals))]
			copy(content[rng.Intn(len(content)-len(lit)):], lit)
		}

		want := plain.Check(context.Background(), content, "/f")
		got := indexed.Check(context.Background(), content, "/f")

		if !slices.Equal(got, want) {
			t.Fatalf("trial %d: index gave %v, running every signature gave %v", trial, got, want)
		}

		hits += len(want)
	}

	if hits == 0 {
		t.Fatal("no signature ever matched, so the test proves nothing")
	}
}
