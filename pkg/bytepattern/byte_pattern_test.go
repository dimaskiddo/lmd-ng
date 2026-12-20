package bytepattern

import (
	"bytes"
	"testing"
	"time"
)

func TestGapCountsAreBoundedSoOffsetsCannotOverflow(t *testing.T) {
	for _, sig := range []string{
		"aabb{9223372036854775807}ccdd",
		"aabb{99999999999}ccdd",
		"aabb{0-9223372036854775807}ccdd",
	} {
		if _, err := Parse(sig); err == nil {
			t.Errorf("%s was accepted", sig)
		}
	}

	// Gaps that are each valid but add up past the bound saturate instead of wrapping.
	p, err := Parse("aabb{16777216}{16777216}ccdd")
	if err != nil {
		t.Fatal(err)
	}

	if p.Match([]byte("aabbccdd"), -1) {
		t.Fatal("matched across a gap longer than the buffer")
	}
}

func TestUnboundedGapSearchIsNotRepeatedForEveryStart(t *testing.T) {
	p, err := Parse("504b*5b436f6e74??6e745f54797065735d2e786d6c")
	if err != nil {
		t.Fatal(err)
	}

	// The second part (a wildcard keeps it off the fast bytes.Index path) sits
	// before every "PK", so no start can ever match.
	buf := append([]byte("[Content_Types].xml"), bytes.Repeat([]byte("PK"), 1<<16)...)

	done := make(chan bool, 1)
	go func() { done <- p.Match(buf, -1) }()

	select {
	case got := <-done:
		if got {
			t.Fatal("matched")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("matching one crafted buffer took more than 2s: the gap search is quadratic")
	}
}

func TestNegatedBytesNeedTheOption(t *testing.T) {
	if _, err := Parse("aa~bbcc"); err == nil {
		t.Fatal("~bb was accepted without AllowNot")
	}

	p, err := ParseOptions("aa~bbcc", Options{AllowNot: true})
	if err != nil {
		t.Fatal(err)
	}

	if !p.Match([]byte{0xaa, 0x01, 0xcc}, -1) || p.Match([]byte{0xaa, 0xbb, 0xcc}, -1) {
		t.Error("~bb must match any byte but bb")
	}

	if p.StaticBytes != 2 || len(p.Required) != 0 {
		t.Errorf("a negated byte is not static: static %d, required %d", p.StaticBytes, len(p.Required))
	}

	if _, err := ParseOptions("aa~??cc", Options{AllowNot: true}); err == nil {
		t.Error("a negated wildcard was accepted")
	}
}

func TestFromRunAndState(t *testing.T) {
	p := FromRun([]MaskedByte{{Value: 'a', Mask: 0xFF}, {Value: 'B', Mask: 0xDF}})

	st := p.NewState([]byte("xxAbyy"))

	if p.MatchAt(&st, 0, 2) {
		t.Fatal("an uppercase A matched a literal a")
	}

	st = p.NewState([]byte("xxabyy"))

	if !p.MatchAt(&st, 0, 2) || st.End() != 4 {
		t.Errorf("MatchAt failed or ended at %d, want a match ending at 4", st.End())
	}

	if _, n := p.Elems[0].MatchLens([]byte("ab"), 0); n != 1 {
		t.Errorf("MatchLens found %d alternatives, want 1", n)
	}
}

func TestAlternatesAreBounded(t *testing.T) {
	if _, err := Parse("aabb(01|02|03|04|05|06|07|08|09)ccdd"); err == nil {
		t.Errorf("more than %d alternates were accepted", MaxAlternates)
	}
}

func TestNibbleWildcardsMatchOnlyTheirNibble(t *testing.T) {
	p, err := Parse("a?5?")
	if err != nil {
		t.Fatal(err)
	}

	if !p.Match([]byte{0xa7, 0x5c}, -1) || !p.Match([]byte{0xaf, 0x50}, -1) {
		t.Error("a? and 5? must accept any other nibble")
	}

	if p.Match([]byte{0xb7, 0x5c}, -1) || p.Match([]byte{0xa7, 0x6c}, -1) {
		t.Error("a nibble wildcard matched a different fixed nibble")
	}

	q, err := Parse("?a?b")
	if err != nil {
		t.Fatal(err)
	}

	if !q.Match([]byte{0x1a, 0x2b}, -1) || q.Match([]byte{0x1b, 0x2b}, -1) {
		t.Error("?a must fix only the low nibble")
	}
}

func TestParseErrors(t *testing.T) {
	for name, sig := range map[string]string{
		"odd hex":             "aabbc",
		"bad digit":           "aazz",
		"bad digit after ?":   "?z",
		"bad digit before ?":  "z?",
		"empty alternates":    "aa()bb",
		"blank alternates":    "aa(|)bb",
		"odd alternate":       "aa(abc|dd)bb",
		"bad alternate digit": "aa(zz|dd)bb",
		"unclosed alternate":  "aa(bb|cc",
		"unclosed gap":        "aa{3",
		"gap upside down":     "aa{5-2}bb",
		"gap not a number":    "aa{x}bb",
		"gap bad upper":       "aa{1-x}bb",
		"gap bad lower":       "aa{x-1}bb",
		"gap negative":        "aa{-}bb",
		"negation":            "aa!bb",
		"stray character":     "aa.bb",
		"only a gap":          "*",
		"empty":               "",
	} {
		if _, err := Parse(sig); err == nil {
			t.Errorf("%s: %q was accepted", name, sig)
		}
	}

	for name, sig := range map[string]string{
		"truncated negation": "aa~b",
		"negated bad digit":  "aa~zz",
	} {
		if _, err := ParseOptions(sig, Options{AllowNot: true}); err == nil {
			t.Errorf("%s: %q was accepted", name, sig)
		}
	}
}

func TestGapForms(t *testing.T) {
	for _, tc := range []struct {
		sig  string
		min  int
		max  int
		data string
		want bool
	}{
		{"aa{2}bb", 2, 2, "\xaa\x00\x00\xbb", true},
		{"aa{2}bb", 2, 2, "\xaa\x00\xbb", false},
		{"aa{-2}bb", 0, 2, "\xaa\xbb", true},
		{"aa{-2}bb", 0, 2, "\xaa\x00\x00\x00\xbb", false},
		{"aa{2-}bb", 2, -1, "\xaa\x00\x00\x00\x00\xbb", true},
		{"aa{2-}bb", 2, -1, "\xaa\x00\xbb", false},
		{"aa{1-2}bb", 1, 2, "\xaa\x00\x00\xbb", true},
		{"aa*bb", 0, -1, "\xaa\x01\x02\x03\xbb", true},
	} {
		p, err := Parse(tc.sig)
		if err != nil {
			t.Fatalf("%s: %v", tc.sig, err)
		}

		if g := p.Gaps[0]; g.Min != tc.min || g.Max != tc.max {
			t.Errorf("%s: gap %+v, want {%d %d}", tc.sig, g, tc.min, tc.max)
		}

		if got := p.Match([]byte(tc.data), -1); got != tc.want {
			t.Errorf("%s on %x: matched %v, want %v", tc.sig, tc.data, got, tc.want)
		}
	}
}

func TestAlternatesPickEveryBranch(t *testing.T) {
	p, err := Parse("aa(01|0203)bb")
	if err != nil {
		t.Fatal(err)
	}

	for _, data := range []string{"\xaa\x01\xbb", "\xaa\x02\x03\xbb"} {
		if !p.Match([]byte(data), -1) {
			t.Errorf("%x did not match", data)
		}
	}

	if p.Match([]byte("\xaa\x02\xbb"), -1) {
		t.Error("a half alternate matched")
	}
}

func TestMatchStartBound(t *testing.T) {
	p, err := Parse("aabb")
	if err != nil {
		t.Fatal(err)
	}

	data := []byte("\x00\x00\x00\xaa\xbb")
	if !p.Match(data, 3) || p.Match(data, 2) {
		t.Error("maxStart must bound where the first byte may sit")
	}

	w, err := Parse("aa??")
	if err != nil {
		t.Fatal(err)
	}

	if !w.Match(data, 3) || w.Match(data, 2) {
		t.Error("maxStart must bound a masked first element as well")
	}

	if e := w.Elems[0]; e.Find(data, 10, -1) != -1 || e.Find(data, 4, 3) != -1 {
		t.Error("Find past the buffer or past maxStart must return -1")
	}
}

func TestHasRequired(t *testing.T) {
	p, err := Parse("aabbcc*ddeeff")
	if err != nil {
		t.Fatal(err)
	}

	if p.HasRequired([]byte("\xaa\xbb\xcc")) {
		t.Error("a buffer lacking the second run satisfied HasRequired")
	}

	if !p.HasRequired([]byte("\xaa\xbb\xcc\x00\xdd\xee\xff")) {
		t.Error("a buffer holding both runs failed HasRequired")
	}

	if p.Match([]byte("\xaa\xbb\xcc"), -1) {
		t.Error("Match must reject on a missing required run")
	}
}

func TestByteCostRanksCommonBytesHigher(t *testing.T) {
	order := []byte{0x00, 0xFF, ' ', 0x90, 'a', 0x01, 0xA0}
	for i := 1; i < len(order); i++ {
		if ByteCost(order[i-1]) <= ByteCost(order[i]) {
			t.Errorf("ByteCost(%#x)=%d must exceed ByteCost(%#x)=%d", order[i-1], ByteCost(order[i-1]), order[i], ByteCost(order[i]))
		}
	}

	for _, b := range []byte{'\n', '\r', '\t'} {
		if ByteCost(b) != ByteCost(' ') {
			t.Errorf("whitespace %q costs %d, want %d", b, ByteCost(b), ByteCost(' '))
		}
	}

	for _, b := range []byte{0xCC, 0x8B, 0x48, 0x89} {
		if ByteCost(b) != ByteCost(0x90) {
			t.Errorf("%#x costs %d, want %d", b, ByteCost(b), ByteCost(0x90))
		}
	}
}
