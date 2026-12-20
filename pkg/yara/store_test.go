package yara

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
)

func loadYARA(t *testing.T, src string) *Store {
	t.Helper()

	s := New()
	if err := s.Load(strings.NewReader(src), "test"); err != nil {
		t.Fatal(err)
	}

	return s
}

func match(s *Store, content string) []string {
	return s.Match(context.Background(), []byte(content), int64(len(content)))
}

func TestYARAFeatures(t *testing.T) {
	tests := []struct {
		name, rule, hit, miss string
	}{
		{"text", `rule r { strings: $a = "evil" condition: $a }`, "xx evil xx", "good"},
		{"nocase", `rule r { strings: $a = "EvIl" nocase condition: $a }`, "an eViL one", "evi1"},
		{"wide", `rule r { strings: $a = "ab" wide condition: $a }`, "a\x00b\x00", "ab"},
		{"ascii wide", `rule r { strings: $a = "abc" ascii wide condition: $a }`, "a\x00b\x00c\x00", "xbc"},
		{"fullword", `rule r { strings: $a = "cmd" fullword condition: $a }`, "run cmd now", "runcmdnow"},
		{"hex", `rule r { strings: $a = { 4D 5A ?? 00 } condition: $a }`, "MZ\x90\x00", "MZ\x90\x01"},
		{"hex nibble", `rule r { strings: $a = { 4? 5A 6A } condition: $a }`, "MZj", "PZj"},
		{"hex jump", `rule r { strings: $a = { 41 42 [1-3] 43 44 } condition: $a }`, "AB__CD", "AB____CD"},
		{"hex alt", `rule r { strings: $a = { 41 ( 42 | 43 44 ) 45 } condition: $a }`, "ACDE", "AXE"},
		{"regex", `rule r { strings: $a = /ev[a-z]+l\(/ condition: $a }`, "x eval( y", "x evl( y"},
		{"regex flags", `rule r { strings: $a = /EVAL/i condition: $a }`, "eval", "ev"},
		{"all of them", `rule r { strings: $a = "aaa" $b = "bbb" condition: all of them }`, "aaa bbb", "aaa"},
		{"2 of them", `rule r { strings: $a = "aaa" $b = "bbb" $c = "ccc" condition: 2 of them }`, "ccc aaa", "aaa"},
		{"any of prefix", `rule r { strings: $s1 = "aaa" $s2 = "bbb" $o = "ccc" condition: any of ($s*) }`, "bbb", "ccc"},
		{"none of", `rule r { strings: $a = "aaa" condition: none of them }`, "zzz", "aaa"},
		{"filesize", `rule r { strings: $a = "aaa" condition: $a and filesize < 10KB }`, "aaa", strings.Repeat("a", 11<<10)},
		{"uint16", `rule r { condition: uint16(0) == 0x5A4D }`, "MZ\x00", "ZM"},
		{"uint32be", `rule r { condition: uint32be(0) == 0x7F454C46 }`, "\x7fELF", "ELF\x7f"},
		{"at", `rule r { strings: $a = "MZ" condition: $a at 0 }`, "MZ..", "..MZ"},
		{"in", `rule r { strings: $a = "tag" condition: $a in (2..6) }`, "..tag", ".........tag"},
		{"offset", `rule r { strings: $a = "ab" condition: @a == 3 }`, "xx ab", "ab"},
		{"nth offset", `rule r { strings: $a = "ab" condition: @a[2] == 3 }`, "ab ab", "ab"},
		{"in anchored on a match", `rule r { strings: $a = "head" $b = "tail" condition: $b in (@a .. @a + 6) }`, "head..tail", "head........tail"},
		{"count", `rule r { strings: $a = "ab" condition: #a >= 3 }`, "ab ab ab", "ab ab"},
		{"arith", `rule r { condition: (filesize + 2) * 2 == 10 }`, "abc", "abcd"},
		{"bitwise", `rule r { condition: (uint8(0) & 0xF0) >> 4 == 4 }`, "A", "a"},
		{"or not", `rule r { strings: $a = "aaa" $b = "bbb" condition: $a or not $b }`, "zzz", "bbb"},
		{"tags and meta", `rule r : tag1 tag2 { meta: author = "x" score = 5 ok = true strings: $a = "aaa" condition: $a }`, "aaa", "b"},
		{"comments", "// c\nrule r { /* m */ strings: $a = \"aaa\" // t\n condition: $a }", "aaa", "b"},
		{"escapes", `rule r { strings: $a = "a\x41\n" condition: $a }`, "aA\n", "aA"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := loadYARA(t, tt.rule)
			if s.TotalCount() != 1 {
				t.Fatalf("rule not loaded, skipped=%v", s.Skipped)
			}

			if got := match(s, tt.hit); !slices.Equal(got, []string{"r"}) {
				t.Errorf("no match on %q: %v", tt.hit, got)
			}

			if got := match(s, tt.miss); len(got) != 0 {
				t.Errorf("unexpected match on %q: %v", tt.miss, got)
			}
		})
	}
}

func TestYARANocaseMaskIsExact(t *testing.T) {
	s := loadYARA(t, `rule r { strings: $a = "abc" nocase condition: $a }`)

	// '!' is 'A' with bit 0x20 flipped; the mask must not treat it as a letter.
	for _, miss := range []string{"!bc", "a\x02c", "ab#"} {
		if got := match(s, miss); len(got) != 0 {
			t.Errorf("%q matched", miss)
		}
	}
}

func TestYARARuleReferencesAndPrivate(t *testing.T) {
	s := loadYARA(t, `
private rule helper { strings: $a = "magic" condition: $a }
rule uses { strings: $b = "body" condition: helper and $b }
rule solo { strings: $c = "magic" condition: $c }`)

	if got := match(s, "magic body"); !slices.Equal(got, []string{"uses", "solo"}) {
		t.Fatalf("got %v, want uses and solo (private never reported)", got)
	}

	if got := match(s, "body"); len(got) != 0 {
		t.Fatalf("helper false, got %v", got)
	}

	if s.TotalCount() != 2 {
		t.Fatalf("TotalCount = %d, want 2", s.TotalCount())
	}
}

func TestYARASkipsWhatItCannotRun(t *testing.T) {
	src := `
import "pe"
import "dotnet"
rule needs_dotnet { condition: dotnet.version == "v4" }
rule uses_entrypoint { condition: entrypoint == 0 }
rule needs_filetype { condition: filetype == "PE" }
rule bad_type { condition: "a" + 1 == 2 }
rule unknown_field { condition: pe.nonexistent == 1 }
rule nocase_bytes { strings: $a = /\xff\xfe/ nocase condition: $a }
rule dup { strings: $a = "dup" condition: $a }
rule dup { strings: $a = "dup2" condition: $a }
rule depends { condition: needs_dotnet }
rule broken { strings: $a = "unclosed condition: $a }
rule good { strings: $a = "fine" condition: $a }`

	s := loadYARA(t, src)

	if got := match(s, "fine"); !slices.Equal(got, []string{"good"}) {
		t.Fatalf("rules after skipped ones must still load, got %v", got)
	}

	if got := match(s, "dup"); !slices.Equal(got, []string{"dup"}) {
		t.Fatalf("first duplicate stays, got %v", got)
	}

	want := map[string]int{
		"module dotnet": 1, "entrypoint": 1, "external": 1, "type": 1, "module field": 1, "regex bytes": 1,
		"duplicate": 1, "dependency": 1, "syntax": 1,
	}

	for reason, n := range want {
		if s.Skipped[reason] != n {
			t.Errorf("Skipped[%q] = %d, want %d (all: %v)", reason, s.Skipped[reason], n, s.Skipped)
		}
	}
}

// winntiRule is the one rule of rfxn.yara that needs a "for" loop.
const winntiRule = `rule winnti {
	strings:
		$load_magic = { C7 44 ?? ?? FF D8 FF E0 }
		$iter = { E9 EA EB EC ED EE EF F0 }
		$jpeg = { FF D8 FF E0 00 00 00 00 00 00 }
	condition:
		uint16( 0 ) == 0x5a4d and $jpeg and ( $load_magic or $iter in ( @jpeg [ 1 ] .. @jpeg [ 1 ] + 200 ) ) and for any i in ( 1 .. #jpeg ) : ( uint8( @jpeg [ i ] + 11 ) != 0 )
}`

func TestYARAForLoops(t *testing.T) {
	const jpeg = "\xFF\xD8\xFF\xE0\x00\x00\x00\x00\x00\x00"

	tests := []struct {
		name, cond, content string
		want                bool
	}{
		{"any true", `for any i in (1..3) : ( i == 2 )`, "x", true},
		{"any false", `for any i in (1..3) : ( i == 9 )`, "x", false},
		{"all true", `for all i in (1..3) : ( i > 0 )`, "x", true},
		{"all false", `for all i in (1..3) : ( i > 1 )`, "x", false},
		{"none true", `for none i in (1..3) : ( i > 5 )`, "x", true},
		{"none false", `for none i in (1..3) : ( i == 3 )`, "x", false},
		{"zero is none", `for 0 i in (1..3) : ( i == 3 )`, "x", false},
		{"n true", `for 2 i in (1..4) : ( i > 2 )`, "x", true},
		{"n false", `for 3 i in (1..4) : ( i > 2 )`, "x", false},
		{"list n true", `for 2 i in (1, 2, 3) : ( i >= 2 )`, "x", true},
		{"list n false", `for 3 i in (1, 2, 3) : ( i >= 2 )`, "x", false},
		{"empty range any", `for any i in (3..1) : ( true )`, "x", false},
		{"empty range all", `for all i in (3..1) : ( true )`, "x", false},
		{"empty range none", `for none i in (3..1) : ( true )`, "x", false},
		{"nested true", `for any i in (1..2) : ( for any j in (1..2) : ( i + j == 4 ) )`, "x", true},
		{"nested false", `for any i in (1..2) : ( for any j in (1..2) : ( i + j == 5 ) )`, "x", false},
		{"inner bound uses outer variable", `for all i in (1..3) : ( for any j in (i..3) : ( j == 3 ) )`, "x", true},
		{"negated", `not for any i in (1..3) : ( i == 9 )`, "x", true},
		{"reads the buffer", `for any i in (0..2) : ( uint8(i) == 0x43 )`, "abC", true},
		{"unknown bound", `for any i in (0..uint32(100)) : ( true )`, "abc", false},
		{"huge range is bounded", `for all i in (0..0x7fffffffffffffff) : ( i >= 0 )`, "x", false},
		{"huge range negated is still unknown", `not for all i in (0..0x7fffffffffffffff) : ( i >= 0 )`, "x", false},
		{"nested huge ranges are bounded", `for all i in (1..1000000) : ( for all j in (1..1000000) : ( true ) )`, "x", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := loadYARA(t, "rule r { condition: "+tt.cond+" }")
			if s.TotalCount() != 1 {
				t.Fatalf("rule not loaded, skipped=%v", s.Skipped)
			}

			if got := len(match(s, tt.content)) == 1; got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}

	s := loadYARA(t, winntiRule)
	if s.TotalCount() != 1 {
		t.Fatalf("winnti rule not loaded, skipped=%v", s.Skipped)
	}

	hit := "MZ" + jpeg + "\x00A" + "\xE9\xEA\xEB\xEC\xED\xEE\xEF\xF0"
	if got := match(s, hit); !slices.Equal(got, []string{"winnti"}) {
		t.Errorf("winnti sample: got %v", got)
	}

	if got := match(s, strings.Replace(hit, "\x00A", "\x00\x00", 1)); len(got) != 0 {
		t.Errorf("winnti sample with a zero byte after the jpeg marker matched: %v", got)
	}
}

func TestYARAForLoopOnACutOffBuffer(t *testing.T) {
	cut := []byte("ab ab ab") // hits at 0, 3 and 6
	size := int64(1 << 20)

	for rule, want := range map[string]bool{
		`rule r { strings: $a = "ab" condition: for any i in (1..#a) : ( @a[i] == 6 ) }`:  true,
		`rule r { strings: $a = "ab" condition: for any i in (1..#a) : ( @a[i] == 99 ) }`: false, // the unread part may hold it
		`rule r { strings: $a = "ab" condition: for all i in (1..#a) : ( @a[i] < 99 ) }`:  false, // more hits may follow
	} {
		if got := len(loadYARA(t, rule).Match(context.Background(), cut, size)) == 1; got != want {
			t.Errorf("%s: fired = %v, want %v", rule, got, want)
		}
	}

	whole := loadYARA(t, `rule r { strings: $a = "ab" condition: for all i in (1..#a) : ( @a[i] < 99 ) }`)
	if got := len(whole.Match(context.Background(), cut, int64(len(cut)))); got != 1 {
		t.Errorf("whole file: got %d matches, want 1", got)
	}
}

func TestYARALoopNestingIsBounded(t *testing.T) {
	deep := `rule deep { condition: for any a in (1..1) : ( for any b in (1..1) : ( for any c in (1..1) : ( for any d in (1..1) : ( for any e in (1..1) : ( true ) ) ) ) ) }`
	dup := `rule dup { condition: for any i in (1..1) : ( for any i in (1..1) : ( true ) ) }`
	good := `rule good { strings: $a = "needle" condition: $a }`

	s := loadYARA(t, deep+"\n"+dup+"\n"+good)

	if got := match(s, "a needle"); !slices.Equal(got, []string{"good"}) {
		t.Fatalf("got %v, want [good]", got)
	}

	if s.SkippedTotal() != 2 {
		t.Errorf("skipped %d rules, want 2 (%v)", s.SkippedTotal(), s.Skipped)
	}
}

func TestYARACutOffBufferIsUnknownNotAbsent(t *testing.T) {
	s := loadYARA(t, `rule r { strings: $a = "head" $b = "legit" condition: $a and not $b }`)

	whole := "head only"
	if got := s.Match(context.Background(), []byte(whole), int64(len(whole))); len(got) != 1 {
		t.Fatalf("whole file should match, got %v", got)
	}

	// The same bytes, but the file is larger than what was read: "legit" may
	// sit in the unread part, so the rule must not fire.
	if got := s.Match(context.Background(), []byte(whole), 1<<20); len(got) != 0 {
		t.Fatalf("cut-off buffer matched on an unknown string: %v", got)
	}

	// A hit found in the buffer is still a hit.
	s = loadYARA(t, `rule r { strings: $a = "head" condition: $a }`)
	if got := s.Match(context.Background(), []byte(whole), 1<<20); len(got) != 1 {
		t.Fatalf("found string must match even when cut off, got %v", got)
	}
}

func TestYARAReadsBeyondBufferAreUnknown(t *testing.T) {
	s := loadYARA(t, `rule r { condition: uint32(100) == 0 or uint8(0) == 1 }`)

	if got := match(s, "\x01"); len(got) != 1 {
		t.Fatalf("or with a true side must hold, got %v", got)
	}

	s = loadYARA(t, `rule r { condition: not (uint32(100) == 0) }`)
	if got := match(s, "abc"); len(got) != 0 {
		t.Fatalf("undefined must stay undefined under not, got %v", got)
	}
}

func TestYARAMatchStopsOnCancel(t *testing.T) {
	s := loadYARA(t, `rule r { strings: $a = "needle" condition: $a }`)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	data := []byte(strings.Repeat("x", 1<<20) + "needle")
	if got := s.Match(ctx, data, int64(len(data))); got != nil {
		t.Fatalf("cancelled scan returned %v", got)
	}
}

func TestYARAMatchIsReusableAndConcurrent(t *testing.T) {
	s := loadYARA(t, `rule r { strings: $a = "needle" condition: $a }`)

	done := make(chan bool)

	for range 8 {
		go func() {
			ok := true

			for range 200 {
				ok = ok && len(match(s, "a needle here")) == 1 && len(match(s, "nothing")) == 0
			}

			done <- ok
		}()
	}

	for range 8 {
		if !<-done {
			t.Fatal("scratch state leaked between scans")
		}
	}
}

func TestYARAHostileRuleFilesCostRulesNotTheProcess(t *testing.T) {
	good := `rule good { strings: $a = "needle" condition: $a }`

	tests := map[string]string{
		"deep parentheses": `rule r { condition: ` + strings.Repeat("(", 100000) + `true` + strings.Repeat(")", 100000) + ` }`,
		"deep not":         `rule r { condition: ` + strings.Repeat("not ", 100000) + `true }`,
		"huge and chain":   `rule r { condition: true` + strings.Repeat(" and true", 100000) + ` }`,
		"number overflow":  `rule r { condition: filesize < 99999999999999999999 }`,
		"size overflow":    `rule r { condition: filesize < 9999999999999MB }`,
		"open string":      "rule r { strings: $a = \"x\" condition: \"abc\n}",
	}

	for name, rule := range tests {
		s := loadYARA(t, rule+"\n"+good)

		if got := match(s, "a needle"); !slices.Equal(got, []string{"good"}) {
			t.Errorf("%s: later rule gave %v, want [good]", name, got)
		}

		if s.SkippedTotal() != 1 {
			t.Errorf("%s: skipped %d rules, want 1", name, s.SkippedTotal())
		}
	}
}

func TestYARARuleWithTooManyPatternsIsSkipped(t *testing.T) {
	saved := maxYARAVariants
	maxYARAVariants = 1000

	t.Cleanup(func() { maxYARAVariants = saved })

	var sb strings.Builder

	sb.WriteString("rule big { strings:\n")

	for i := range 50 {
		sb.WriteString("$s" + strings.Repeat("a", i+1) + " = \"abc\" xor\n")
	}

	sb.WriteString("condition: any of them }\nrule good { strings: $a = \"needle\" condition: $a }\n")

	s := loadYARA(t, sb.String())

	if got := match(s, "a needle"); !slices.Equal(got, []string{"good"}) {
		t.Fatalf("got %v, want [good]", got)
	}

	if s.Skipped["too many strings"] != 1 {
		t.Errorf("Skipped = %v, want the big rule counted once", s.Skipped)
	}
}

func TestYARAHugeOffsetReadIsUnknownNotAPanic(t *testing.T) {
	s := loadYARA(t, `rule r { condition: uint32(0x7fffffffffffffff) == 1 }`)

	if got := match(s, "abcd"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestYARALoadRefusesAnOversizedRulesFile(t *testing.T) {
	r := io.LimitReader(zeroReader{}, maxYARASource+1)

	if err := New().Load(r, "big"); err == nil {
		t.Fatal("a rules file over the limit was accepted")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestYARACountOnACutOffBufferIsALowerBound(t *testing.T) {
	cut := []byte("ab ab ab")
	size := int64(1 << 20) // the file goes on beyond what was read

	for rule, want := range map[string]bool{
		`rule r { strings: $a = "ab" condition: #a >= 3 }`: true,
		`rule r { strings: $a = "ab" condition: #a > 2 }`:  true,
		`rule r { strings: $a = "ab" condition: #a >= 4 }`: false, // may or may not be, so no alert
		`rule r { strings: $a = "ab" condition: #a < 5 }`:  false,
		`rule r { strings: $a = "ab" condition: #a == 3 }`: false,
	} {
		got := len(loadYARA(t, rule).Match(context.Background(), cut, size)) == 1
		if got != want {
			t.Errorf("%s: fired = %v, want %v", rule, got, want)
		}
	}
}

func TestYARAUnknownFileSizeIsNotTakenAsTheBufferSize(t *testing.T) {
	s := loadYARA(t, `rule small { condition: filesize < 100 }`)

	if got := s.Match(context.Background(), []byte("abc"), -1); len(got) != 0 {
		t.Fatalf("a file of unknown size matched filesize < 100: %v", got)
	}
}

func TestYARAMultiPartHexChecksItsRequiredRunsOncePerBuffer(t *testing.T) {
	rule := `rule r { strings: $a = { 41 42 43 [0-4] 44 45 46 } condition: $a }`

	for name, tc := range map[string]struct {
		data string
		want bool
	}{
		"both runs":             {"xx ABC.DEF xx", true},
		"second run is absent":  {"ABC ABC ABC ABC", false},
		"out of gap range":      {"ABC.........DEF", false},
		"first run only twice":  {"ABCABC", false},
		"second occurrence hit": {"ABC..........ABC.DEF", true},
	} {
		if got := fires(t, rule, []byte(tc.data)); got != tc.want {
			t.Errorf("%s: fired = %v, want %v", name, got, tc.want)
		}
	}
}
