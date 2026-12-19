package clamav

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func matches(t *testing.T, offset, hexSig string, content []byte, fileSize int64) bool {
	t.Helper()

	sig, err := compileNDBSignature("Test.Sig", NDBTargetAny, offset, hexSig)
	if err != nil {
		t.Fatalf("compile %q at %q: %v", hexSig, offset, err)
	}

	store := NewNDBStore()
	store.Signatures = append(store.Signatures, sig)

	return len(store.Match(context.Background(), content, fileSize)) == 1
}

func TestNDBMatchesHighBytes(t *testing.T) {
	// Go regexp works on runes: bytes >= 0x80 never matched [\x00-\xff] or \xNN.
	content := []byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0xff, 0x80, 0x90, 0xa0, 0xb1, 0xc2, 0xd3, 0x00}

	if !matches(t, "*", "deadbeef??8090a0b1", content, int64(len(content))) {
		t.Error("pattern with high literal bytes and ?? wildcard must match")
	}
	if !matches(t, "*", "deadbeef*a0b1c2d3", content, int64(len(content))) {
		t.Error("* gap spanning high bytes must match")
	}
	if !matches(t, "*", "deadbeef{1-3}8090a0b1", content, int64(len(content))) {
		t.Error("{n-m} gap over high bytes must match")
	}
	if !matches(t, "*", "deadbeefff8?90a0b1", content, int64(len(content))) {
		t.Error("nibble wildcard on high byte must match")
	}
	if matches(t, "*", "deadbeef??8091a0b1", content, int64(len(content))) {
		t.Error("wrong byte must not match")
	}
}

func TestNDBGaps(t *testing.T) {
	body := append([]byte("AAAA"), bytes.Repeat([]byte{0x01}, 5000)...)
	body = append(body, []byte("BBBB")...)
	hexA, hexB := "41414141", "42424242"

	cases := []struct {
		sig  string
		want bool
	}{
		{hexA + "{5000}" + hexB, true},
		{hexA + "{4999}" + hexB, false},
		{hexA + "{-5000}" + hexB, true},
		{hexA + "{-4999}" + hexB, false},
		{hexA + "{5000-}" + hexB, true},
		{hexA + "{5001-}" + hexB, false},
		{hexA + "{4000-6000}" + hexB, true},
		{hexA + "{1-10}" + hexB, false},
		{hexA + "*" + hexB, true},
		{hexA + "{2000-}" + hexB, true}, // above Go's regexp repeat limit of 1000
	}

	for _, c := range cases {
		if got := matches(t, "*", c.sig, body, int64(len(body))); got != c.want {
			t.Errorf("%s: match = %v, want %v", c.sig, got, c.want)
		}
	}
}

func TestNDBBoundedGapBacktracks(t *testing.T) {
	// First "AAAA" at 0 has no "BBBB" within {0-2}; the second one does.
	content := []byte("AAAA..........AAAA.BBBB")
	if !matches(t, "*", "41414141{0-2}42424242", content, int64(len(content))) {
		t.Error("matcher must retry later occurrences of the first element")
	}
}

func TestNDBAlternates(t *testing.T) {
	if !matches(t, "*", "4141414141(42|4344|45464748)4a4a4b", []byte("..AAAAACDJJK.."), 12) {
		t.Error("alternate of different lengths must match")
	}
	if matches(t, "*", "4141414141(42|4344)4a4a4b", []byte("..AAAAAEFJJK.."), 12) {
		t.Error("no alternate matches")
	}
}

func TestNDBMinimumStaticBytes(t *testing.T) {
	for _, sig := range []string{"aabb??", "????????", "aabb??cc{-2}", "aabbccddeeff00"} {
		if _, err := compileNDBSignature("S", NDBTargetAny, "*", sig); err == nil {
			t.Errorf("%q has fewer than 8 static bytes and must be rejected", sig)
		}
	}

	if _, err := compileNDBSignature("S", NDBTargetAny, "*", "aabb??ccddeeff0011"); err != nil {
		t.Errorf("8 static bytes with a wildcard must compile: %v", err)
	}
}

func TestNDBOffsets(t *testing.T) {
	content := []byte("0123456789DEADBEEF-tail")
	hexSig := "4445414442454546" // DEADBEEF
	size := int64(len(content))

	cases := []struct {
		offset string
		want   bool
	}{
		{"*", true},
		{"10", true},
		{"9", false}, // exact offset: must start at byte 10, not "from 9 on"
		{"11", false},
		{"8,2", true}, // floating: start within [8, 10]
		{"0,9", false},
		{"0,10", true},
		{"EOF-13", true}, // 23 - 13 = 10
		{"EOF-12", false},
	}

	for _, c := range cases {
		if got := matches(t, c.offset, hexSig, content, size); got != c.want {
			t.Errorf("offset %q: match = %v, want %v", c.offset, got, c.want)
		}
	}
}

func TestNDBEOFOffsetNeedsWholeFile(t *testing.T) {
	// Only the first 23 bytes were read of a 1000-byte file: the tail is unknown.
	content := []byte("0123456789DEADBEEF-tail")
	if matches(t, "EOF-13", "4445414442454546", content, 1000) {
		t.Error("EOF-relative offsets cannot be evaluated against a truncated read")
	}
}

func TestNDBMalformedOffsetsDoNotPanic(t *testing.T) {
	content := []byte("0123456789DEADBEEF-tail")

	for _, offset := range []string{"-5", "1,9223372036854775807", "9223372036854775807", "EOF--3", "EOF-9223372036854775807", "99999999999999999999", "x,y", ",", "5,"} {
		sig, err := compileNDBSignature("S", NDBTargetAny, offset, "4445414442454546")
		if err != nil {
			continue // rejected at load: fine
		}

		store := NewNDBStore()
		store.Signatures = append(store.Signatures, sig)
		store.Match(context.Background(), content, int64(len(content))) // must not panic
	}
}

func TestNDBStructuralOffsetsRejected(t *testing.T) {
	for _, offset := range []string{"EP+0", "EP-4", "EP+0,100", "S0+0", "S1+16", "SE0", "SL+10"} {
		if _, err := compileNDBSignature("S", NDBTargetPE, offset, "4445414442454546"); err == nil {
			t.Errorf("offset %q needs PE parsing and must be rejected at load, not silently match anywhere", offset)
		}
	}
}

func TestNDBUnsupportedSyntaxRejected(t *testing.T) {
	for _, sig := range []string{"!(aa|bb)ccddeeff", "aabbccdd(B)eeff", "aabbccdd(", "aabbccdd{", "aabbccdd{x}eeff", "aabbccdd{5-2}eeff", "aabbcc", "zz", "aabbccd"} {
		if _, err := compileNDBSignature("S", NDBTargetAny, "*", sig); err == nil {
			t.Errorf("%q must be rejected", sig)
		}
	}
}

func TestNDBPathologicalPatternIsBounded(t *testing.T) {
	// Many unbounded gaps over repetitive data would blow up a naive backtracker.
	sig := strings.Repeat("41414141*", 12) + "42424242"
	content := bytes.Repeat([]byte("AAAA"), 20000)

	if matches(t, "*", sig, content, int64(len(content))) {
		t.Fatal("pattern has no terminating BBBB and must not match")
	}
}

func TestNDBSearchBudgetBoundsWorstCase(t *testing.T) {
	// Every literal is present, so the prefilter passes, but the gaps force a
	// quadratic search that only the step budget stops.
	sig := strings.Repeat("41414141*", 12) + "42424242{0-1}43434343"
	content := append([]byte("BBBB."), bytes.Repeat([]byte("AAAA"), 20000)...)
	content = append(content, []byte("CCCC")...)

	start := time.Now()
	if matches(t, "*", sig, content, int64(len(content))) {
		t.Fatal("BBBB precedes every AAAA, so the pattern cannot match")
	}

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("search took %v, the budget must bound it", elapsed)
	}
}

func TestGapCountsAreBoundedSoOffsetsCannotOverflow(t *testing.T) {
	for _, sig := range []string{
		"aabb{9223372036854775807}ccdd",
		"aabb{99999999999}ccdd",
		"aabb{0-9223372036854775807}ccdd",
	} {
		if _, err := parseBytePattern(sig); err == nil {
			t.Errorf("%s was accepted", sig)
		}
	}

	// Gaps that are each valid but add up past the bound saturate instead of wrapping.
	p, err := parseBytePattern("aabb{16777216}{16777216}ccdd")
	if err != nil {
		t.Fatal(err)
	}

	if p.match([]byte("aabbccdd"), -1) {
		t.Fatal("matched across a gap longer than the buffer")
	}
}

func TestUnboundedGapSearchIsNotRepeatedForEveryStart(t *testing.T) {
	p, err := parseBytePattern("504b*5b436f6e74??6e745f54797065735d2e786d6c")
	if err != nil {
		t.Fatal(err)
	}

	// The second part (a wildcard keeps it off the fast bytes.Index path) sits
	// before every "PK", so no start can ever match.
	buf := append([]byte("[Content_Types].xml"), bytes.Repeat([]byte("PK"), 1<<16)...)

	done := make(chan bool, 1)
	go func() { done <- p.match(buf, -1) }()

	select {
	case got := <-done:
		if got {
			t.Fatal("matched")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("matching one crafted buffer took more than 2s: the gap search is quadratic")
	}
}

func TestEOFOffsetNeedsAKnownFileSize(t *testing.T) {
	body := []byte("the very tall tale")

	if matches(t, "EOF-9", "74616c6c2074616c65", body, -1) {
		t.Error("an EOF-relative offset was evaluated against a buffer whose file size is unknown")
	}

	if !matches(t, "EOF-9", "74616c6c2074616c65", body, int64(len(body))) {
		t.Error("the same signature must match when the size is known")
	}
}
