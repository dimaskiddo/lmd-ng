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
