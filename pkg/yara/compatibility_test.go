package yara

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fires loads one rule file and reports whether "r" fires on data.
func fires(t *testing.T, rules string, data []byte) bool {
	t.Helper()

	s := loadYARA(t, rules)
	if s.TotalCount() == 0 {
		t.Fatalf("rule not loaded, skipped=%v\n%s", s.Skipped, rules)
	}

	return slices.Contains(s.MatchInput(context.Background(), Input{
		Head: data, Size: int64(len(data)), File: bytes.NewReader(data), Path: "/srv/www/Evil.PHP",
	}), "r")
}

func TestYARAConditionLanguage(t *testing.T) {
	tests := []struct {
		name, cond, data string
		want             bool
	}{
		{"undefined is false in or", `not (1 \ 0 == 1 or false)`, "", true},
		{"undefined is false in and", `not (1 \ 0 == 1 and true)`, "", true},
		{"not undefined stays undefined", `not (1 \ 0 == 1)`, "", false},
		{"defined", `not defined (1 \ 0)`, "", true},
		{"defined value", `defined 5`, "", true},
		{"float sum", `1.5 + 1 == 2.5`, "", true},
		{"integer division", `10 \ 4 == 2`, "", true},
		{"float division", `10.0 \ 4 == 2.5`, "", true},
		{"modulo", `10 % 4 == 2`, "", true},
		{"negative shift is undefined", `(1 << -1) == 0`, "", false},
		{"big shift is zero", `(1 << 64) == 0`, "", true},
		{"string order", `"abc" < "abd"`, "", true},
		{"contains", `"abc" contains "b"`, "", true},
		{"icontains", `"ABC" icontains "b"`, "", true},
		{"startswith", `"abc" startswith "ab"`, "", true},
		{"endswith", `"abc" endswith "bc"`, "", true},
		{"iequals", `"ABC" iequals "abc"`, "", true},
		{"matches", `"abc" matches /^a.c$/`, "", true},
		{"matches nocase", `"ABC" matches /abc/i`, "", true},
		{"matches no", `"abd" matches /^a.c$/`, "", false},
		{"bitwise binds tighter than equality", `0x0F & 0x3C == 0x0C`, "", true},
		{"equality binds looser than relational", `1 < 2 == 1`, "", true},
		{"int readers", `int16be(0) == -2 and uint32(0) == 0x0000feff`, "\xff\xfe\x00\x00", true},
		{"signed int8", `int8(0) == -1`, "\xff", true},
		{"filename external", `filename == "Evil.PHP"`, "", true},
		{"extension external", `extension == ".php"`, "", true},
		{"filepath external", `filepath contains "/srv/"`, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fires(t, "rule r { condition: "+tt.cond+" }", []byte(tt.data)); got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestYARAStringModifiersAndForms(t *testing.T) {
	xored := string([]byte{'a' ^ 0x41, 'b' ^ 0x41, 'c' ^ 0x41})
	wideXor := string([]byte{'a' ^ 0x05, 0 ^ 0x05, 'b' ^ 0x05, 0 ^ 0x05})

	tests := []struct {
		name, rule, hit, miss string
	}{
		{"xor", `rule r { strings: $a = "abc" xor condition: $a }`, "..." + xored, "...abd"},
		{"xor range", `rule r { strings: $a = "abc" xor(0x40-0x42) condition: $a }`, xored, string([]byte{'a' ^ 0x10, 'b' ^ 0x10, 'c' ^ 0x10})},
		{"xor wide", `rule r { strings: $a = "ab" xor(5) wide condition: $a }`, wideXor, "ab"},
		{"base64", `rule r { strings: $a = "Hello World" base64 condition: $a }`, "x SGVsbG8gV29ybG x", "SGVsbG8"},
		{"base64 shifted by one byte", `rule r { strings: $a = "Hello World" base64 condition: $a }`, "xx hlbGxvIFdvcmxk", "none"},
		{"hex not", `rule r { strings: $a = { 41 ~42 43 } condition: $a }`, "AXC", "ABC"},
		{"hex not nibble", `rule r { strings: $a = { 41 ~4? } condition: $a }`, "A\x50", "AB"},
		{"hex jump in alternation", `rule r { strings: $a = { 41 ( 42 [1-2] | 43 ) 44 } condition: $a }`, "AB12D", "ABD"},
		{"hex jump in alternation other branch", `rule r { strings: $a = { 41 ( 42 [1-2] | 43 ) 44 } condition: $a }`, "ACD", "AXD"},
		{"hex comment", "rule r { strings: $a = { 41 // c\n 42 /* x */ 43 } condition: $a }", "ABC", "AB"},
		{"hex unbounded jump", `rule r { strings: $a = { 41 [-] 42 } condition: $a }`, "A.......B", "BA"},
		{"regex dot is one byte", `rule r { strings: $a = /a.c/ condition: $a }`, "a\xffc", "a\xc3\xa9c"},
		{"regex negated class is one byte", `rule r { strings: $a = /a[^x]c/ condition: $a }`, "a\xffc", "a\xc3\xa9c"},
		{"regex high byte", `rule r { strings: $a = /\xff\xfe/ condition: $a }`, "..\xff\xfe..", "..\xfe\xff.."},
		{"regex wide", `rule r { strings: $a = /ab+c/ wide condition: $a }`, "a\x00b\x00b\x00c\x00", "abbc"},
		{"regex wide and ascii", `rule r { strings: $a = /ab+c/ ascii wide condition: $a }`, "abbc", "ab"},
		{"regex repeat from zero", `rule r { strings: $a = /xa{,2}y/ condition: $a }`, "xaay", "xaaay"},
		{"regex dotall", `rule r { strings: $a = /a.b/s condition: $a }`, "a\nb", "ab"},
		{"fullword regex", `rule r { strings: $a = /cm+d/ fullword condition: $a }`, "x cmmd y", "xcmmdy"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !fires(t, tt.rule, []byte(tt.hit)) {
				t.Errorf("no match on %q", tt.hit)
			}

			if fires(t, tt.rule, []byte(tt.miss)) {
				t.Errorf("unexpected match on %q", tt.miss)
			}
		})
	}
}

func TestYARAStringCountsOffsetsAndLengths(t *testing.T) {
	tests := []struct {
		name, rule, data string
		want             bool
	}{
		{"length of a text match", `rule r { strings: $a = "abc" condition: !a == 3 }`, "xabc", true},
		{"length of a hex match", `rule r { strings: $a = { 41 [1-3] 42 } condition: !a == 4 }`, "A..B", true},
		{"nth length", `rule r { strings: $a = "ab" condition: !a[2] == 2 }`, "ab ab", true},
		{"missing nth is undefined", `rule r { strings: $a = "ab" condition: not defined @a[5] }`, "ab", true},
		{"count in range", `rule r { strings: $a = "ab" condition: #a in (0..5) == 2 }`, "ab ab ab", true},
		{"regex matches overlap", `rule r { strings: $a = /a+/ condition: #a == 3 and @a[1] == 0 and @a[3] == 2 and !a[1] == 3 and !a[3] == 1 }`, "aaa", true},
		{"regex match at each start", `rule r { strings: $a = /a+/ condition: $a at 1 and $a at 2 }`, "aaa", true},
		{"anchored regex keeps its edges", `rule r { strings: $a = /^a+/ condition: #a == 1 }`, "aaa", true},
		{"a match longer than the window is kept", `rule r { strings: $a = /x[a-z]+/ condition: #a == 1 and !a[1] == 5001 }`, "x" + strings.Repeat("a", 5000), true},
		{"octal number", `rule r { condition: 0o17 == 15 }`, "x", true},
		{"a long run of matches is a lower bound", `rule r { strings: $a = "ab" condition: #a < 1500 }`, strings.Repeat("ab ", 2000), false},
		{"but still counts as many", `rule r { strings: $a = "ab" condition: #a >= 900 }`, strings.Repeat("ab ", 2000), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fires(t, tt.rule, []byte(tt.data)); got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestYARASets(t *testing.T) {
	strs := `strings: $a = "aaa" $b = "bbb" $c = "ccc" $d = "ddd" `

	tests := []struct {
		name, cond, data string
		want             bool
	}{
		{"any at", `any of ($a, $b) at 0`, "bbb", true},
		{"any at no", `any of ($a, $b) at 1`, "bbb", false},
		{"n in", `2 of ($a, $b, $c) in (0..10)`, "aaa bbb", true},
		{"n in no", `2 of ($a, $b, $c) in (0..3)`, "aaa bbb", false},
		{"percent", `50% of them`, "aaa ccc", true},
		{"percent no", `50% of them`, "aaa", false},
		{"all in", `all of ($a, $b) in (0..10)`, "aaa bbb", true},
		{"dynamic n", `(1 + 1) of them`, "aaa bbb", true},
		{"for of anonymous", `for any of ($a, $b) : ( $ at 0 )`, "bbb ccc", true},
		{"for of count", `for all of ($a, $b) : ( # >= 2 )`, "aaa bbb aaa bbb", true},
		{"for of count no", `for all of ($a, $b) : ( # >= 2 )`, "aaa bbb aaa", false},
		{"for of offset", `for any of them : ( @ == 4 )`, "aaa bbb", true},
		{"for of length", `for 2 of them : ( ! == 3 )`, "aaa bbb", true},
		{"for of quantified by number", `for 2 of ($a, $b, $c) : ( $ )`, "aaa ccc", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fires(t, "rule r { "+strs+"condition: "+tt.cond+" }", []byte(tt.data)); got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}

	rules := `
rule a1 { strings: $x = "one" condition: $x }
rule a2 { strings: $x = "two" condition: $x }
private rule a3 { strings: $x = "three" condition: $x }
rule r { condition: 2 of (a*) }
rule all_of { condition: all of (a1, a2) }`

	s := loadYARA(t, rules)

	if got := match(s, "one three"); !slices.Equal(got, []string{"a1", "r"}) {
		t.Errorf("rule set with a private member: got %v", got)
	}

	if got := match(s, "one two"); !slices.Equal(got, []string{"a1", "a2", "r", "all_of"}) {
		t.Errorf("rule sets: got %v", got)
	}
}

func TestYARAGlobalRuleGatesOnlyItsOwnFile(t *testing.T) {
	s := New()

	for _, src := range []string{
		`global rule g { strings: $g = "ok" condition: $g } rule r { strings: $a = "x" condition: $a }`,
		`rule other { strings: $a = "x" condition: $a }`,
	} {
		if err := s.Load(strings.NewReader(src), "test"); err != nil {
			t.Fatal(err)
		}
	}

	if got := match(s, "x"); !slices.Equal(got, []string{"other"}) {
		t.Errorf("a false global rule must silence its own file only, got %v", got)
	}

	if got := match(s, "x ok"); !slices.Equal(got, []string{"g", "r", "other"}) {
		t.Errorf("with the global rule true, got %v", got)
	}
}

func TestYARAIncludeStaysInsideTheRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	write := func(path, body string) string {
		t.Helper()

		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}

		return path
	}

	write(filepath.Join(root, "lib", "inc.yar"), `rule included { strings: $a = "inc" condition: $a }`)
	write(filepath.Join(root, "lib", "loop.yar"), `include "loop.yar"`+"\n"+`rule looped { strings: $a = "loop" condition: $a }`)
	write(filepath.Join(outside, "secret.yar"), `rule leaked { strings: $a = "leak" condition: $a }`)

	main := write(filepath.Join(root, "main.yar"), strings.Join([]string{
		`include "lib/inc.yar"`,
		`include "lib/loop.yar"`,
		`include "../` + filepath.Base(outside) + `/secret.yar"`,
		`include "` + filepath.Join(outside, "secret.yar") + `"`,
		`include "missing.yar"`,
		`rule main { strings: $a = "main" condition: $a }`,
	}, "\n"))

	s := New()
	if err := s.LoadFile(main, root); err != nil {
		t.Fatal(err)
	}

	if got := match(s, "inc loop leak main"); !slices.Equal(got, []string{"included", "looped", "main"}) {
		t.Fatalf("got %v", got)
	}

	if s.Skipped["include"] != 4 {
		t.Errorf("Skipped = %v, want 4 refused includes (outside twice, missing, itself)", s.Skipped)
	}

	// Without a root there is nothing to follow.
	plain := loadYARA(t, `include "lib/inc.yar"`+"\n"+`rule main { strings: $a = "main" condition: $a }`)
	if plain.Skipped["include"] != 1 || len(match(plain, "main")) != 1 {
		t.Errorf("an include with no folder to read from: skipped %v", plain.Skipped)
	}
}

func TestYARAModules(t *testing.T) {
	abc := []byte("abc")
	all := make([]byte, 256)

	for i := range all {
		all[i] = byte(i)
	}

	md5abc := md5.Sum(abc)

	tests := []struct {
		name, cond string
		data       []byte
		want       bool
	}{
		{"entropy of every byte", `math.entropy(0, filesize) == 8`, all, true},
		{"entropy of a string", `math.entropy("aaaa") == 0`, nil, true},
		{"mean", `math.mean(0, filesize) == math.MEAN_BYTES`, all, true},
		{"deviation", `math.deviation(0, filesize, math.MEAN_BYTES) > 63`, all, true},
		{"count", `math.count(0x61, 0, filesize) == 3`, []byte("a.a.a"), true},
		{"percentage", `math.percentage(0x61, 0, filesize) == 0.6`, []byte("a.a.a"), true},
		{"mode", `math.mode(0, filesize) == 0x61`, []byte("aab"), true},
		{"in_range", `math.in_range(5, 1, 10)`, nil, true},
		{"min and max", `math.min(2, 3) == 2 and math.max(2, 3) == 3`, nil, true},
		{"abs", `math.abs(-5) == 5`, nil, true},
		{"to_string", `math.to_string(255, 16) == "ff"`, nil, true},
		{"to_number", `math.to_number(true) == 1`, nil, true},
		{"range outside the file is undefined", `math.entropy(1000, 10) > 0`, abc, false},
		{"entropy of an empty range is zero", `math.entropy(0, 0) == 0`, abc, true},
		{"min and max compare as unsigned", `math.min(-1, 2) == 2 and math.max(-1, 2) == -1`, nil, true},
		{"negative numbers in hex are unsigned", `math.to_string(-1, 16) == "ffffffffffffffff"`, nil, true},
		{"base 2 is not offered", `math.to_string(5, 2) == "101"`, nil, false},
		{"libyara entropy of a string", `math.entropy("AABB") == 1.0`, nil, true},
		{"libyara deviation of a string", `math.deviation("AAAAA", 0.0) == 65.0 and math.deviation("ABAB", 65.0) == 0.5`, nil, true},
		{"libyara deviation of a range", `math.deviation(2, 4, 65.0) == 0.5`, []byte("ABABABAB"), true},
		{"libyara mean of a string", `math.mean("ABCABC") == 66.0`, nil, true},
		{"libyara mean of a range", `math.mean(0, 3) == 66.0`, []byte("ABCABC"), true},
		{"libyara serial correlation of a string", `math.serial_correlation("BCA") == -0.5`, nil, true},
		{"libyara serial correlation of a range", `math.serial_correlation(1, 3) == -0.5`, []byte("ABCABC"), true},
		{"libyara monte carlo of a string", `math.monte_carlo_pi("ABCDEF123456987") < 0.3`, nil, true},
		{"libyara monte carlo of a range", `math.monte_carlo_pi(3, 15) < 0.3`, []byte("123ABCDEF123456987DE"), true},
		{"mean of an empty string is undefined", `math.mean("") == 0`, nil, false},
		{"md5", `hash.md5(0, filesize) == "` + hex.EncodeToString(md5abc[:]) + `"`, abc, true},
		{"sha1", `hash.sha1(0, filesize) == "a9993e364706816aba3e25717850c26c9cd0d89d"`, abc, true},
		{"sha256", `hash.sha256(0, filesize) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"`, abc, true},
		{"crc32", `hash.crc32(0, filesize) == 0x352441c2`, abc, true},
		{"checksum32", `hash.checksum32(0, filesize) == 294`, abc, true},
		{"hash of a string", `hash.md5("abc") == "900150983cd24fb0d6963f7d28e17f72"`, nil, true},
		{"hash range is clamped to the file", `hash.md5(0, 1000) == hash.md5(0, filesize)`, abc, true},
		{"string length", `string.length("abc") == 3`, nil, true},
		{"string to_int", `string.to_int("ff", 16) == 255`, nil, true},
		{"time now", `time.now() > 1000000000`, nil, true},
		{"console is true", `console.log("hello")`, nil, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := `import "math" import "hash" import "string" import "time" import "console"
rule r { condition: ` + tt.cond + ` }`

			if got := fires(t, rule, tt.data); got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestYARAModuleReadsBeyondTheHead(t *testing.T) {
	data := bytes.Repeat([]byte("a"), 1<<16)
	data = append(data, bytes.Repeat([]byte("b"), 1<<16)...)

	s := loadYARA(t, `import "hash" import "math"
rule r { condition: hash.md5(1 << 16, 1 << 16) == hash.md5(1 << 16, 1 << 16) and math.count(0x62, 0, filesize) == 65536 and uint8(100000) == 0x62 }`)

	in := Input{Head: data[:1024], Size: int64(len(data)), File: bytes.NewReader(data)}
	if got := s.MatchInput(context.Background(), in); !slices.Equal(got, []string{"r"}) {
		t.Errorf("with the file at hand: %v", got)
	}

	in.File = nil
	if got := s.MatchInput(context.Background(), in); len(got) != 0 {
		t.Errorf("with only the head, the rest is unknown and the rule must not fire: %v", got)
	}
}

// buildPE returns a small PE32 DLL with one section and one import,
// KERNEL32.dll CreateFileA, and an export table naming "Exported".
func buildPE() []byte {
	b := make([]byte, 0x600)
	le := binary.LittleEndian

	copy(b, "MZ")
	le.PutUint32(b[0x3C:], 0x80)
	copy(b[0x80:], "PE\x00\x00")

	fh := b[0x84:]
	le.PutUint16(fh[0:], 0x14c)   // machine
	le.PutUint16(fh[2:], 1)       // sections
	le.PutUint32(fh[4:], 12345)   // timestamp
	le.PutUint16(fh[16:], 0xE0)   // optional header size
	le.PutUint16(fh[18:], 0x2102) // characteristics: dll, executable, 32-bit

	opt := b[0x98:]
	le.PutUint16(opt[0:], 0x10b)
	le.PutUint32(opt[16:], 0x1000)   // entry point rva
	le.PutUint32(opt[28:], 0x400000) // image base
	le.PutUint32(opt[32:], 0x1000)   // section alignment
	le.PutUint32(opt[36:], 0x200)    // file alignment
	le.PutUint32(opt[60:], 0x200)    // size of headers
	le.PutUint16(opt[68:], 3)        // subsystem
	le.PutUint32(opt[92:], 16)       // data directories
	le.PutUint32(opt[96:], 0x1200)   // export rva
	le.PutUint32(opt[100:], 0x80)    // export size
	le.PutUint32(opt[104:], 0x1100)  // import rva
	le.PutUint32(opt[108:], 0x28)    // import size

	sec := b[0x98+0xE0:]
	copy(sec, ".text")
	le.PutUint32(sec[8:], 0x1000)      // virtual size
	le.PutUint32(sec[12:], 0x1000)     // virtual address
	le.PutUint32(sec[16:], 0x400)      // raw size
	le.PutUint32(sec[20:], 0x200)      // raw pointer
	le.PutUint32(sec[36:], 0x60000020) // code, execute, read

	// import table at rva 0x1100 (file 0x300)
	imp := b[0x300:]
	le.PutUint32(imp[0:], 0x1140)  // original first thunk
	le.PutUint32(imp[12:], 0x1180) // name
	le.PutUint32(imp[16:], 0x1140) // first thunk
	le.PutUint32(b[0x340:], 0x11A0)
	copy(b[0x380:], "KERNEL32.dll")
	copy(b[0x3A2:], "CreateFileA")

	// export table at rva 0x1200 (file 0x400)
	exp := b[0x400:]
	le.PutUint32(exp[12:], 0x1260) // dll name
	le.PutUint32(exp[16:], 1)      // ordinal base
	le.PutUint32(exp[20:], 1)      // functions
	le.PutUint32(exp[24:], 1)      // names
	le.PutUint32(exp[28:], 0x1240) // address table
	le.PutUint32(exp[32:], 0x1248) // name table
	le.PutUint32(exp[36:], 0x124C) // ordinal table
	le.PutUint32(b[0x440:], 0x1000)
	le.PutUint32(b[0x448:], 0x1270)
	le.PutUint16(b[0x44C:], 0)
	copy(b[0x460:], "lib.dll")
	copy(b[0x470:], "Exported")

	return b
}

func TestYARAPEModule(t *testing.T) {
	pe := buildPE()
	md5ImpHash := md5.Sum([]byte("kernel32.createfilea"))

	tests := []struct {
		name, cond string
		want       bool
	}{
		{"is pe", `pe.is_pe == 1 and pe.machine == pe.MACHINE_I386`, true},
		{"headers", `pe.number_of_sections == 1 and pe.timestamp == 12345 and pe.subsystem == pe.SUBSYSTEM_WINDOWS_CUI`, true},
		{"image base", `pe.image_base == 0x400000 and pe.size_of_headers == 0x200`, true},
		{"characteristics", `pe.characteristics & pe.DLL != 0 and pe.is_dll() and pe.is_32bit() and not pe.is_64bit()`, true},
		{"entry point", `pe.entry_point == 0x200 and pe.entry_point_raw == 0x1000`, true},
		{"section", `pe.sections[0].name == ".text" and pe.sections[0].raw_data_size == 0x400 and pe.sections[0].characteristics & pe.SECTION_MEM_EXECUTE != 0`, true},
		{"section loop", `for any s in pe.sections : ( s.name == ".text" and s.virtual_address == 0x1000 )`, true},
		{"section loop no", `for any s in pe.sections : ( s.name == ".data" )`, false},
		{"section index", `pe.section_index(".text") == 0 and pe.section_index(0x250) == 0 and not defined pe.section_index(".none")`, true},
		{"rva to offset", `pe.rva_to_offset(0x1010) == 0x210`, true},
		{"import by name", `pe.imports("kernel32.dll", "CreateFileA") == 1 and pe.imports("KERNEL32.DLL", "CreateFileW") == 0`, true},
		{"import count", `pe.imports("kernel32.dll") == 1 and pe.number_of_imports == 1 and pe.number_of_imported_functions == 1`, true},
		{"import regex", `pe.imports(/kernel/i, /^Create/) == 1`, true},
		{"imphash", `pe.imphash() == "` + hex.EncodeToString(md5ImpHash[:]) + `"`, true},
		{"import names ignore case", `pe.imports("kernel32.dll", "createfilea") == 1`, true},
		{"no offset in the virtual tail of a section", `not defined pe.rva_to_offset(0x1500)`, true},
		{"rva below the first section maps from the start of the file", `pe.rva_to_offset(0x100) == 0x100`, true},
		{"first byte of a section", `pe.rva_to_offset(0x1000) == 0x200`, true},
		{"last byte of a section's raw data", `pe.rva_to_offset(0x13FF) == 0x5FF`, true},
		{"first byte past the raw data", `not defined pe.rva_to_offset(0x1400)`, true},
		{"rva past the end of the file", `not defined pe.rva_to_offset(0x20000)`, true},
		{"import details", `pe.import_details[0].library_name == "KERNEL32.dll" and pe.import_details[0].functions[0].name == "CreateFileA"`, true},
		{"import rva", `pe.import_rva("kernel32.dll", "createfilea") == 0x1140`, true},
		{"export by name", `pe.exports("Exported") and not pe.exports("Other") and pe.exports_index("Exported") == 0`, true},
		{"export by ordinal", `pe.exports(1) and pe.number_of_exports == 1 and pe.dll_name == "lib.dll"`, true},
		{"export details", `pe.export_details[0].name == "Exported" and pe.export_details[0].ordinal == 1`, true},
		{"data directory", `pe.data_directories[1].virtual_address == 0x1100`, true},
		{"overlay", `pe.overlay.size == 0`, true},
		{"not a section", `pe.sections[5].name == ".text"`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := `import "pe" rule r { condition: ` + tt.cond + ` }`

			if got := fires(t, rule, pe); got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}

	// Only the headers are in the head; the tables are read from the file.
	s := loadYARA(t, `import "pe" rule r { condition: pe.imports("kernel32.dll", "CreateFileA") and pe.exports("Exported") }`)
	in := Input{Head: pe[:0x300], Size: int64(len(pe)), File: bytes.NewReader(pe)}

	if got := s.MatchInput(context.Background(), in); !slices.Equal(got, []string{"r"}) {
		t.Errorf("tables beyond the head: %v", got)
	}

	// Not a PE: everything about it is undefined, and not-undefined is false too.
	for _, cond := range []string{`pe.is_dll()`, `not pe.is_dll()`, `pe.machine == 0`, `pe.imports("a.dll", "f") == 0`} {
		if fires(t, `import "pe" rule r { condition: `+cond+` }`, []byte("plain text, not a program")) {
			t.Errorf("%s fired on a file that is not a PE", cond)
		}
	}
}

func TestYARAPEModuleSurvivesDamage(t *testing.T) {
	good := buildPE()
	le := binary.LittleEndian

	// Each damaged file must be read as far as it goes, and what lies beyond is
	// absent, never invented.
	for name, tc := range map[string]struct {
		mangle func([]byte)
		cond   string
	}{
		"import name outside the file": {func(b []byte) { le.PutUint32(b[0x300+12:], 0xFFFFFFF0) }, `pe.is_pe == 1 and pe.number_of_imports == 0`},
		"a long run of thunks": {func(b []byte) {
			for i := 0; i < 16; i++ {
				le.PutUint32(b[0x340+4*i:], 0x11A0)
			}
		}, `pe.number_of_imported_functions == 16`},
		"huge section count":      {func(b []byte) { le.PutUint16(b[0x86:], 0xFFFF) }, `pe.is_pe == 1 and pe.number_of_sections == 65535`},
		"huge export count":       {func(b []byte) { le.PutUint32(b[0x400+20:], 0xFFFFFFFF) }, `pe.is_pe == 1 and pe.number_of_exports == 0`},
		"bad lfanew":              {func(b []byte) { le.PutUint32(b[0x3C:], 0xFFFFFFF0) }, `not defined pe.is_pe`},
		"short optional header":   {func(b []byte) { le.PutUint16(b[0x84+16:], 0x10) }, `pe.is_pe == 1 and pe.size_of_optional_header == 16`},
		"export outside the file": {func(b []byte) { le.PutUint32(b[0x98+96:], 0x70000000) }, `pe.is_pe == 1 and pe.number_of_exports == 0`},
	} {
		b := slices.Clone(good)
		tc.mangle(b)

		if !fires(t, `import "pe" rule r { condition: `+tc.cond+` }`, b) {
			t.Errorf("%s: %q did not hold", name, tc.cond)
		}
	}
}

// buildELF returns a small x86-64 object of the given type with one loadable
// segment and a dynamic segment of three entries.
func buildELF(typ uint16) []byte {
	b := make([]byte, 0x200)
	le := binary.LittleEndian

	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], typ)
	le.PutUint16(b[18:], 62)   // EM_X86_64
	le.PutUint32(b[20:], 1)    // version
	le.PutUint64(b[24:], 0x78) // entry
	le.PutUint64(b[32:], 64)   // program header offset
	le.PutUint16(b[52:], 64)
	le.PutUint16(b[54:], 56) // program header size
	le.PutUint16(b[56:], 2)  // program headers
	le.PutUint16(b[58:], 64) // section header size

	ph := b[64:]
	le.PutUint32(ph[0:], 1) // PT_LOAD
	le.PutUint32(ph[4:], 5) // R+X
	le.PutUint64(ph[8:], 0)
	le.PutUint64(ph[16:], 0)
	le.PutUint64(ph[24:], 0)
	le.PutUint64(ph[32:], 0x200)
	le.PutUint64(ph[40:], 0x200)
	le.PutUint64(ph[48:], 0x1000)

	dyn := b[64+56:]
	le.PutUint32(dyn[0:], 2) // PT_DYNAMIC
	le.PutUint32(dyn[4:], 6)
	le.PutUint64(dyn[8:], 0x1c0)
	le.PutUint64(dyn[16:], 0x1c0)
	le.PutUint64(dyn[24:], 0x1c0)
	le.PutUint64(dyn[32:], 48)
	le.PutUint64(dyn[40:], 48)
	le.PutUint64(dyn[48:], 8)

	le.PutUint64(b[0x1c0:], 1) // DT_NEEDED
	le.PutUint64(b[0x1c8:], 5)
	le.PutUint64(b[0x1d0:], 5) // DT_STRTAB
	le.PutUint64(b[0x1d8:], 6)

	return b
}

func TestYARAELFModule(t *testing.T) {
	elf := buildELF(3)

	for cond, want := range map[string]bool{
		`elf.type == elf.ET_DYN and elf.machine == elf.EM_X86_64`:                      true,
		`elf.number_of_segments == 2 and elf.segments[0].type == elf.PT_LOAD`:          true,
		`elf.segments[0].flags & elf.PF_X != 0 and elf.segments[0].file_size == 0x200`: true,
		`not defined elf.entry_point`:                                                  true,
		`elf.ph_offset == 64 and elf.ph_entry_size == 56`:                              true,
		`elf.type == elf.ET_EXEC`:                                                      false,
		`for any p in elf.segments : ( p.type == elf.PT_LOAD )`:                        true,
		`elf.dynamic_section_entries == 3 and elf.dynamic[0].type == elf.DT_NEEDED`:    true,
		`not defined elf.symtab_entries and not defined elf.dynsym_entries`:            true,
	} {
		if got := fires(t, `import "elf" rule r { condition: `+cond+` }`, elf); got != want {
			t.Errorf("%s: fired = %v, want %v", cond, got, want)
		}
	}

	if !fires(t, `import "elf" rule r { condition: elf.entry_point == 0x78 }`, buildELF(2)) {
		t.Error("an executable's entry point is mapped through its program headers")
	}

	notELF := []byte("not an elf")

	if fires(t, `import "elf" rule r { condition: elf.type == elf.ET_DYN }`, notELF) {
		t.Error("a file that is not an ELF has undefined fields")
	}

	if !fires(t, `import "elf" rule r { condition: not defined elf.type }`, notELF) {
		t.Error("defined must see an ELF field of a file that is not one as undefined")
	}

	// A whole file that is too short for the tables its header names still has
	// that header, and no table.
	short := elf[:100]
	if !fires(t, `import "elf" rule r { condition: elf.number_of_segments == 2 and not defined elf.segments[0].type and elf.type == elf.ET_DYN }`, short) {
		t.Error("a short ELF keeps its header fields and has no segments")
	}

	// A head that is only the start of a longer file says nothing about the rest.
	s := loadYARA(t, `import "elf" rule r { condition: elf.number_of_segments == 2 }
rule n { condition: not elf.number_of_segments == 2 }`)

	if got := s.MatchInput(context.Background(), Input{Head: elf[:100], Size: int64(len(elf))}); len(got) != 0 {
		t.Errorf("a cut-off ELF must not be read as complete: %v", got)
	}
}

func TestYARAELFWithATableDebugElfRefusesStillHasItsHeaderAndSegments(t *testing.T) {
	le := binary.LittleEndian

	for name, edit := range map[string]func([]byte){
		"name table index past the sections": func(b []byte) {
			le.PutUint64(b[40:], 0x100)
			le.PutUint16(b[60:], 2)
			le.PutUint16(b[62:], 5)
		},
		"section table past the end of the file": func(b []byte) {
			le.PutUint64(b[40:], 0x1f0)
			le.PutUint16(b[60:], 4)
			le.PutUint16(b[62:], 1)
		},
	} {
		b := buildELF(3)
		edit(b)

		rule := `import "elf" rule r { condition: elf.number_of_segments == 2 and elf.segments[0].type == elf.PT_LOAD and
			elf.dynamic_section_entries == 3 and elf.sh_entry_size == 64 and elf.number_of_sections > 0 and not defined elf.sections[0].type }`

		if !fires(t, rule, b) {
			t.Errorf("%s: the header and the segments must still be read", name)
		}
	}
}

func TestYARAELF32OfFiftyTwoBytesHasItsHeaderOffsets(t *testing.T) {
	b := make([]byte, 52)
	le := binary.LittleEndian

	copy(b, "\x7fELF\x01\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 3)
	le.PutUint32(b[28:], 0x34)
	le.PutUint32(b[32:], 0x100)
	le.PutUint16(b[42:], 32)
	le.PutUint16(b[46:], 40)

	if !fires(t, `import "elf" rule r { condition: elf.machine == elf.EM_386 and elf.ph_offset == 0x34 and elf.sh_offset == 0x100 and elf.ph_entry_size == 32 and elf.sh_entry_size == 40 }`, b) {
		t.Error("the offsets of a 52 byte ELF32 must be read")
	}
}
