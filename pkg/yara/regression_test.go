package yara

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestYARARuleReferenceOnCutOffDataIsUnknown(t *testing.T) {
	s := loadYARA(t, `
rule a { strings: $x = "zzz" condition: $x }
rule b { strings: $y = "yyy" condition: $y and not a }`)

	if got := s.Match(context.Background(), []byte("yyy"), 3); !slices.Equal(got, []string{"b"}) {
		t.Errorf("complete data without the other rule's string: %v", got)
	}

	if got := s.Match(context.Background(), []byte("yyy"), 1000); len(got) != 0 {
		t.Errorf("the other rule's string may sit in the unread part: %v", got)
	}
}

func TestYARAGlobalRuleThatNamesAPrivateRule(t *testing.T) {
	s := loadYARA(t, `
private rule p { strings: $a = "MZ" condition: $a at 0 }
global rule g { condition: p }
rule hit { strings: $b = "evil" condition: $b }`)

	if got := match(s, "MZ evil"); !slices.Equal(got, []string{"g", "hit"}) {
		t.Errorf("global rule is true: %v", got)
	}

	if got := match(s, "xx evil"); len(got) != 0 {
		t.Errorf("global rule is false and silences the file: %v", got)
	}
}

func TestYARARegexEdgesAreTheEdgesOfTheData(t *testing.T) {
	tests := []struct {
		name, rule, data string
		want             bool
	}{
		{"start anchor holds once", `rule r { strings: $a = /^ab./ condition: #a == 1 }`, "abXabX", true},
		{"word edges", `rule r { strings: $a = /\bfoo\b/ condition: #a == 2 }`, "foo foo xfoo", true},
		{"utf-8 text is bytes", "rule r { strings: $a = /caf\xc3\xa9/ condition: $a }", "caf\xc3\xa9", true},
		{"a single byte is not the letter", "rule r { strings: $a = /caf\xc3\xa9/ condition: $a }", "caf\xe9", false},
		{"a high byte in a class", `rule r { strings: $a = /[\x80-\xff]{2}/ condition: $a }`, "a\xc3\xa9b", true},
		{"dot is one byte", `rule r { strings: $a = /a.b/ condition: $a }`, "a\xffb", true},
		{"dot is not two bytes", `rule r { strings: $a = /a.b/ condition: $a }`, "a\xc3\xa9b", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fires(t, tt.rule, []byte(tt.data)); got != tt.want {
				t.Errorf("fired = %v, want %v", got, tt.want)
			}
		})
	}

	s := loadYARA(t, `rule r { strings: $a = /^abc/ wide condition: $a }`)
	if s.TotalCount() != 0 || s.Skipped["regex wide anchor"] != 1 {
		t.Errorf("a wide regex that looks at the edges of the text must be skipped: %v", s.Skipped)
	}
}

func TestYARAFormsLibyaraRefusesAreNotRun(t *testing.T) {
	for name, rule := range map[string]string{
		"hex wide":           `rule r { strings: $a = { 41 42 } wide condition: $a }`,
		"hex nocase":         `rule r { strings: $a = { 41 42 } nocase condition: $a }`,
		"hex fullword":       `rule r { strings: $a = { 41 42 } fullword condition: $a }`,
		"regex xor":          `rule r { strings: $a = /ab/ xor condition: $a }`,
		"jump at the end":    `rule r { strings: $a = { 41 42 [2-4] } condition: $a }`,
		"jump at the start":  `rule r { strings: $a = { [2] 41 42 } condition: $a }`,
		"escape of Go only":  `rule r { strings: $a = /\pL+/ condition: $a }`,
		"flag group":         `rule r { strings: $a = /(?i)abc/ condition: $a }`,
		"octal escape":       `rule r { strings: $a = /\101/ condition: $a }`,
		"braced hex escape":  `rule r { strings: $a = /\x{41}/ condition: $a }`,
		"start of text only": `rule r { strings: $a = /\A/ condition: $a }`,
	} {
		if s := loadYARA(t, rule); s.TotalCount() != 0 {
			t.Errorf("%s was loaded", name)
		}
	}
}

func TestYARAWildcardRuleSetWithASkippedRule(t *testing.T) {
	s := loadYARA(t, `
import "dotnet"
rule Mal_x { condition: dotnet.is_dotnet }
rule r { strings: $a = "a" condition: any of (Mal*) }`)

	if s.TotalCount() != 0 || s.Skipped["dependency"] != 1 {
		t.Errorf("a set that misses a skipped rule is not what the rule says: %v", s.Skipped)
	}
}

func TestYARADynamicPercentageHasARange(t *testing.T) {
	q := func(n int64) yquant {
		return yquant{kind: qCount, pct: true, dyn: &yexpr{typ: tInt, fn: func(*yctx) yval { return vint(n) }}}
	}

	for n, want := range map[int64]int64{0: 0, -5: 0, 101: 0, 50: 1, 100: 0} {
		// One of two members is true: 50% holds, 100% does not.
		if got := q(n).decide(&yctx{}, 1, 0, 2); got.i != want {
			t.Errorf("%d%%: %d, want %d", n, got.i, want)
		}
	}
}

func TestYARANestedCallsAreBounded(t *testing.T) {
	deep := strings.Repeat("uint8(", 3000) + "0" + strings.Repeat(")", 3000)

	s := New()
	if err := s.Load(strings.NewReader(`rule r { condition: `+deep+` == 0 }`), "test"); err != nil {
		t.Fatal(err)
	}

	if s.TotalCount() != 0 {
		t.Error("a rule nested thousands deep was loaded")
	}
}

func TestYARAWildPatternBytesAreBudgeted(t *testing.T) {
	s := New()
	rule := `rule r { strings: $a = "` + strings.Repeat("A", 1<<20) + `" xor wide condition: $a }`

	if err := s.Load(strings.NewReader(rule), "test"); err != nil {
		t.Fatal(err)
	}

	if s.TotalCount() != 0 || s.Skipped["too many strings"] != 1 {
		t.Errorf("a megabyte string with 512 forms must be skipped: %v", s.Skipped)
	}
}

func TestYARAHitsPastTheCapAreUnknownWhenMoreThanOnePassMadeThem(t *testing.T) {
	data := strings.Repeat("ab ", 1200)

	// One pattern, one pass: the first matches are the first in the file.
	if !fires(t, `rule r { strings: $a = "ab" condition: @a[1] == 0 }`, []byte(data)) {
		t.Error("a single-pattern string keeps its first matches in order")
	}

	// An ascii and a wide form are two passes; once the cap is hit, a later
	// match may have been dropped, so the index is unknown.
	if fires(t, `rule r { strings: $a = "ab" ascii wide condition: @a[1] == 0 }`, []byte(data)) {
		t.Error("an offset read from a capped, multi-pass list is unknown")
	}
}

// buildBigPE is buildPE with room for tables beyond the first section data.
func buildBigPE() []byte {
	b := append(buildPE(), make([]byte, 0x1000)...)
	le := binary.LittleEndian

	sec := b[0x98+0xE0:]
	le.PutUint32(sec[8:], 0x2000)     // virtual size
	le.PutUint32(sec[16:], 0xC00)     // raw size
	le.PutUint32(b[0x98+56:], 0x2000) // size of image

	return b
}

func TestYARAPEDelayImports(t *testing.T) {
	b := buildBigPE()
	le := binary.LittleEndian

	// delay table at rva 0x1300 (file 0x500): one descriptor, then the all-zero end.
	le.PutUint32(b[0x98+96+8*13:], 0x1300)
	le.PutUint32(b[0x98+96+8*13+4:], 0x40)

	d := b[0x500:]
	le.PutUint32(d[0:], 1)       // attributes: relative addresses
	le.PutUint32(d[4:], 0x1340)  // dll name
	le.PutUint32(d[12:], 0x1380) // address table
	le.PutUint32(d[16:], 0x1360) // name table

	copy(b[0x540:], "USER32.dll")
	le.PutUint32(b[0x560:], 0x13A0) // name table: one hint/name entry
	le.PutUint32(b[0x580:], 0x1000) // address table
	copy(b[0x5A2:], "MessageBoxA")

	for _, tt := range []struct {
		name, cond string
		want       bool
	}{
		{"counts", `pe.number_of_delayed_imports == 1 and pe.number_of_delayed_imported_functions == 1`, true},
		{"by flag", `pe.imports(pe.IMPORT_DELAYED, "user32.dll", "messageboxa") == 1`, true},
		{"not in the standard table", `pe.imports("user32.dll", "MessageBoxA") == 0 and pe.imports(pe.IMPORT_STANDARD, "user32.dll") == 0`, true},
		{"any table", `pe.imports(pe.IMPORT_ANY, "kernel32.dll") == 1 and pe.imports(pe.IMPORT_ANY, "user32.dll") == 1`, true},
		{"details", `pe.delayed_import_details[0].library_name == "USER32.dll" and pe.delayed_import_rva("user32.dll", "MessageBoxA") == 0x1380`, true},
	} {
		if got := fires(t, `import "pe" rule r { condition: `+tt.cond+` }`, b); got != tt.want {
			t.Errorf("%s: fired = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestYARAPEResourceWalkIsBounded(t *testing.T) {
	b := buildBigPE()
	le := binary.LittleEndian

	le.PutUint32(b[0x98+96+16:], 0x1400) // resource table rva
	le.PutUint32(b[0x98+96+20:], 0x810)

	// Every entry of the directory is a subdirectory that is the directory itself.
	d := b[0x600:]
	le.PutUint16(d[14:], 256)

	for i := 0; i < 256; i++ {
		le.PutUint32(d[16+8*i:], uint32(i))
		le.PutUint32(d[20+8*i:], 0x80000000)
	}

	if !fires(t, `import "pe" rule r { condition: pe.number_of_resources == 0 }`, b) {
		t.Error("a resource tree that points back at itself must end without resources")
	}
}

func TestYARAPEImphashOfAFileWithNoImports(t *testing.T) {
	b := buildPE()
	binary.LittleEndian.PutUint32(b[0x98+104:], 0) // no import table

	if !fires(t, `import "pe" rule r { condition: pe.imphash() == "d41d8cd98f00b204e9800998ecf8427e" }`, b) {
		t.Error("the import hash of nothing is the MD5 of the empty string")
	}
}

func TestYARAPERichHeaderCountsUses(t *testing.T) {
	b := buildPE()
	le := binary.LittleEndian

	const key = 0x1234

	words := []uint32{0x536e6144 ^ key, key, key, key, 0x01057809 ^ key, 7 ^ key}
	for i, w := range words {
		le.PutUint32(b[0x40+4*i:], w)
	}

	copy(b[0x58:], "Rich")
	le.PutUint32(b[0x5c:], key)

	for _, tt := range []struct {
		cond string
		want bool
	}{
		{`pe.rich_signature.toolid(0x0105) == 7 and pe.rich_signature.version(0x7809) == 7`, true},
		{`pe.rich_signature.version(0x7809, 0x0105) == 7 and pe.rich_signature.toolid(0x0105, 0x7809) == 7`, true},
		{`pe.rich_signature.toolid(1) == 0`, true},
		{`pe.rich_signature.length == 24 and pe.rich_signature.key == 0x1234`, true},
	} {
		if got := fires(t, `import "pe" rule r { condition: `+tt.cond+` }`, b); got != tt.want {
			t.Errorf("%s: fired = %v, want %v", tt.cond, got, tt.want)
		}
	}
}

func TestYARAPEChecksumIsTheLoadersChecksum(t *testing.T) {
	b := buildPE()

	var sum uint32

	for i := 0; i+2 <= len(b); i += 2 {
		if i == 0xD8 || i == 0xDA { // the CheckSum field reads as zero
			continue
		}

		sum += uint32(binary.LittleEndian.Uint16(b[i:]))
		sum = sum&0xffff + sum>>16
	}

	sum = sum&0xffff + sum>>16

	want := sum&0xffff + uint32(len(b))

	if !fires(t, `import "pe" rule r { condition: pe.calculate_checksum() == `+strconv.FormatUint(uint64(want), 10)+` }`, b) {
		t.Errorf("checksum is not %d", want)
	}
}

func TestYARAModuleOfACutOffFileIsUnknown(t *testing.T) {
	pe := buildPE()
	head := pe[:0x300]

	s := loadYARA(t, `import "pe"
rule absent { condition: not pe.imports("kernel32.dll", "CreateFileA") }
rule other { condition: not pe.imports("x.dll", "f") }`)

	cut := Input{Head: head, Size: int64(len(pe))}
	if got := s.MatchInput(context.Background(), cut); len(got) != 0 {
		t.Errorf("tables past the head and no file to read them from: %v", got)
	}

	full := Input{Head: pe, Size: int64(len(pe)), File: bytes.NewReader(pe)}
	if got := s.MatchInput(context.Background(), full); !slices.Equal(got, []string{"other"}) {
		t.Errorf("with the whole file: %v", got)
	}
}

func TestYARAPEOptionalHeaderSizeOnlyPlacesTheSectionTable(t *testing.T) {
	for _, size := range []uint16{0x40, 0xF0} {
		b := buildPE()
		binary.LittleEndian.PutUint16(b[0x84+16:], size)

		cond := `pe.is_pe == 1 and pe.size_of_optional_header == ` + strconv.Itoa(int(size)) + ` and pe.image_base == 0x400000`
		if !fires(t, `import "pe" rule r { condition: `+cond+` }`, b) {
			t.Errorf("a size field of %#x made the header unreadable", size)
		}
	}
}

func TestYARAPEDebugPathStopsAtTheLimit(t *testing.T) {
	build := func(path []byte) []byte {
		b := buildBigPE()
		le := binary.LittleEndian

		le.PutUint32(b[0x98+96+8*6:], 0x1700) // debug directory rva (file 0x900)
		le.PutUint32(b[0x98+96+8*6+4:], 28)

		le.PutUint32(b[0x900+12:], 2)     // CodeView
		le.PutUint32(b[0x900+24:], 0xA00) // raw data

		copy(b[0xA00:], "RSDS")

		b = append(b[:0xA18], path...)

		return b
	}

	short := build(append(bytes.Repeat([]byte("A"), 300), 0, 'x'))
	if !fires(t, `import "pe" import "string" rule r { condition: string.length(pe.pdb_path) == 300 }`, short) {
		t.Error("a path longer than 256 bytes was cut")
	}

	long := build(bytes.Repeat([]byte("A"), 6000))
	if !fires(t, `import "pe" rule r { condition: pe.is_pe == 1 and not defined pe.pdb_path }`, long) {
		t.Error("a string that fills the limit without ending is not a path")
	}
}

// pkcs7 builds a certificate table entry that holds a signature by signer, with
// other in the certificate set, over the digest of a SHA-256 hash.
func pkcs7(signer, other []byte, digest []byte) []byte {
	der := func(class, tag int, parts ...[]byte) []byte {
		out, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: bytes.Join(parts, nil)})
		if err != nil {
			panic(err)
		}

		return out
	}

	must := func(v any) []byte {
		out, err := asn1.Marshal(v)
		if err != nil {
			panic(err)
		}

		return out
	}

	cert, err := x509.ParseCertificate(signer)
	if err != nil {
		panic(err)
	}

	alg := must(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue})

	spc := der(0, 16, der(0, 16, must(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15})), der(0, 16, alg, must(digest)))
	encap := der(0, 16, must(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}), der(2, 0, spc))
	info := der(0, 16, must(1), der(0, 16, cert.RawIssuer, must(cert.SerialNumber)), alg)
	signed := der(0, 16, must(1), der(0, 17, alg), encap, der(2, 0, signer, other), der(0, 17, info))
	body := der(0, 16, must(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}), der(2, 0, signed))

	for len(body)%8 != 0 {
		body = append(body, 0)
	}

	entry := make([]byte, 8, 8+len(body))
	binary.LittleEndian.PutUint32(entry, uint32(8+len(body)))
	binary.LittleEndian.PutUint16(entry[4:], 0x0200)
	binary.LittleEndian.PutUint16(entry[6:], 2)

	return append(entry, body...)
}

func testCertificate(t *testing.T, name string, serial int64) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Unix(1600000000, 0),
		NotAfter:     time.Unix(1700000000, 0),
	}, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func TestYARAPESignatures(t *testing.T) {
	digest := bytes.Repeat([]byte{0xAB}, 32)
	table := pkcs7(testCertificate(t, "Test Signer", 0x1234), testCertificate(t, "Other Test Cert", 7), digest)

	b := buildBigPE()
	off := len(b)
	b = append(b, table...)

	le := binary.LittleEndian
	le.PutUint32(b[0x98+96+8*4:], uint32(off)) // the security directory holds a file offset
	le.PutUint32(b[0x98+96+8*4+4:], uint32(len(table)))

	for _, tt := range []struct{ name, cond string }{
		{"one signature and no verdict", `pe.number_of_signatures == 1 and not defined pe.is_signed`},
		{"signer", `pe.signatures[0].subject == "/CN=Test Signer" and pe.signatures[0].serial == "12:34"`},
		{"certificate set", `pe.signatures[0].number_of_certificates == 2 and pe.signatures[0].certificates[1].subject == "/CN=Other Test Cert"`},
		{"algorithm", `pe.signatures[0].algorithm == "ecdsa-with-SHA256" and pe.signatures[0].algorithm_oid == "1.2.840.10045.4.3.2"`},
		{"digest", `pe.signatures[0].digest_alg == "sha256" and pe.signatures[0].digest == "` + hex.EncodeToString(digest) + `"`},
		{"valid on a day inside", `pe.signatures[0].valid_on(1650000000)`},
		{"not valid after the end", `not pe.signatures[0].valid_on(1700000001)`},
		{"not valid before the start", `not pe.signatures[0].valid_on(1599999999)`},
		{"valid_on in a loop", `for any s in pe.signatures : ( s.valid_on(1650000000) and s.subject == "/CN=Test Signer" )`},
		{"valid_on in a loop, too late", `not for any s in pe.signatures : ( s.valid_on(1800000000) )`},
		{"certificates in a loop", `for any s in pe.signatures : ( for any c in s.certificates : ( c.subject == "/CN=Other Test Cert" ) )`},
	} {
		if !fires(t, `import "pe" rule r { condition: `+tt.cond+` }`, b) {
			t.Errorf("%s: %q did not hold", tt.name, tt.cond)
		}
	}

	// valid_on on a signature that does not exist is undefined, not false.
	if fires(t, `import "pe" rule r { condition: not pe.signatures[3].valid_on(1650000000) }`, b) {
		t.Error("valid_on of a missing signature must be undefined")
	}
}

func TestYARAPESignatureTableThatCannotBeReadSaysNothingAboutSigning(t *testing.T) {
	le := binary.LittleEndian

	// Bigger than the bound but inside the file: neither signed nor unsigned.
	huge := append(buildBigPE(), make([]byte, peMaxCertTable+0x2000)...)
	le.PutUint32(huge[0x98+96+8*4:], 0x1600)
	le.PutUint32(huge[0x98+96+8*4+4:], peMaxCertTable+0x100)

	if !fires(t, `import "pe" rule r { condition: pe.is_pe == 1 and not defined pe.is_signed and not defined pe.number_of_signatures }`, huge) {
		t.Error("a table over the bound must leave the answer open")
	}

	// A table that does not fit in the file is unsigned.
	small := buildBigPE()
	le.PutUint32(small[0x98+96+8*4:], 0x1000)
	le.PutUint32(small[0x98+96+8*4+4:], 0x200000)

	if !fires(t, `import "pe" rule r { condition: pe.is_signed == 0 and pe.number_of_signatures == 0 }`, small) {
		t.Error("a table past the end of the file is no signature")
	}
}

func init() {
	registerModule(&ymodule{name: "boom", funcs: map[string][]*yfunc{
		"go": {{ret: tInt, call: func(*yctx, []yval) yval { panic("a module function failed") }}},
	}})
}

func TestYARAModuleFunctionThatPanicsIsUnknown(t *testing.T) {
	s := loadYARA(t, `import "boom"
rule a { condition: not defined boom.go() }
rule b { condition: boom.go() == 0 }
rule c { condition: true }`)

	data := []byte("data")
	if got := s.MatchInput(context.Background(), Input{Head: data, Size: int64(len(data)), File: bytes.NewReader(data)}); !slices.Equal(got, []string{"c"}) {
		t.Errorf("a failed function must leave rules that use it unanswered: %v", got)
	}
}

func TestYARAPEImportTablesOfJunkAreReadWithinABudget(t *testing.T) {
	const (
		descriptors = 16384
		tableAt     = 0x53000 // file offset of the thunk table every descriptor shares
		thunks      = 100000
		shift       = 0xE00 // rva = file offset + shift in the one big section
	)

	b := append(buildPE(), make([]byte, tableAt+4*thunks+16)...)
	le := binary.LittleEndian

	sec := b[0x98+0xE0:]
	le.PutUint32(sec[8:], 0x100000)
	le.PutUint32(sec[16:], uint32(len(b)-0x200))
	le.PutUint32(b[0x98+56:], 0x200000)
	le.PutUint32(b[0x98+104:], 0x1200+shift)
	le.PutUint32(b[0x98+108:], descriptors*20)

	for i := 0; i < descriptors; i++ {
		d := b[0x1200+20*i:]
		le.PutUint32(d[0:], tableAt+shift)
		le.PutUint32(d[12:], 0x52000+shift)
		le.PutUint32(d[16:], tableAt+shift)
	}

	copy(b[0x52000:], "A.dll")

	for i := 0; i < thunks; i++ {
		le.PutUint32(b[tableAt+4*i:], 0xFFFFFFFF) // an ordinal above any real one
	}

	began := time.Now()

	if !fires(t, `import "pe" rule r { condition: pe.number_of_imports == 0 and pe.number_of_imported_functions == 0 }`, b) {
		t.Error("tables of junk entries must give no imports")
	}

	if took := time.Since(began); took > 20*time.Second {
		t.Errorf("reading junk import tables took %v", took)
	}
}

func TestYARARangeCachesStopGrowingAndStillAnswer(t *testing.T) {
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i * 7)
	}

	c := &yctx{data: data, size: int64(len(data))}

	for off := int64(0); off < 2000; off++ {
		h, st := c.hist(off, 16)
		if st != yOK || h.total != 16 {
			t.Fatalf("hist(%d, 16) = %v, %v", off, h, st)
		}

		c.cached(yrange{"x", off, 16}, func() yval { return vint(off) })
	}

	if len(c.hists) > maxCachedRanges || len(c.memo) > maxCachedRanges {
		t.Errorf("caches hold %d and %d ranges, want at most %d", len(c.hists), len(c.memo), maxCachedRanges)
	}

	want := newHist(data[1999 : 1999+16])

	if got, _ := c.hist(1999, 16); got.counts != want.counts {
		t.Error("a range past the cache limit counted the wrong bytes")
	}
}

func TestYARASlidingWindowEntropyRuleRunsOnALargeFile(t *testing.T) {
	data := make([]byte, 256<<10)
	for i := range data {
		data[i] = byte(i % 251)
	}

	if fires(t, `import "math" rule r { condition: for any i in (0..filesize-16) : (math.entropy(i, 16) > 8.0) }`, data) {
		t.Error("no 16 byte window has more than 4 bits of entropy")
	}
}

func TestYARARulesThatLibyaraDoesNotReadAreNotLoaded(t *testing.T) {
	for name, rule := range map[string]string{
		"unterminated string":  "rule r { strings: $a = \"abc\n condition: $a }",
		"size suffix on a hex": `rule r { condition: 0x10KB == 16 }`,
		"octal digit too big":  `rule r { condition: 0o18 == 1 }`,
	} {
		s := New()
		if err := s.Load(strings.NewReader(rule), "test"); err == nil && s.TotalCount() != 0 {
			t.Errorf("%s: the rule was loaded", name)
		}
	}
}

func TestYARAMatchAtTheEndOfACutOffHeadIsNotTakenForTheEndOfTheFile(t *testing.T) {
	for _, tt := range []struct {
		name, rule, head string
		size             int64
		want             bool
	}{
		{"fullword at the cut", `rule r { strings: $a = "foo" fullword condition: $a }`, "foo", 1000, false},
		{"fullword at the end of the file", `rule r { strings: $a = "foo" fullword condition: $a }`, "foo", 3, true},
		{"fullword before the cut", `rule r { strings: $a = "foo" fullword condition: $a }`, "foo bar", 1000, true},
		{"end anchor at the cut", `rule r { strings: $a = /abc$/ condition: $a }`, "xabc", 1000, false},
		{"end anchor at the end of the file", `rule r { strings: $a = /abc$/ condition: $a }`, "xabc", 4, true},
		{"word edge at the cut", `rule r { strings: $a = /foo\b/ condition: $a }`, "foo", 1000, false},
		{"regex fullword at the cut", `rule r { strings: $a = /fo+/ fullword condition: $a }`, "foo", 1000, false},
		{"regex without edges at the cut", `rule r { strings: $a = /fo+/ condition: $a }`, "foo", 1000, true},
	} {
		s := loadYARA(t, tt.rule)
		got := slices.Contains(s.Match(context.Background(), []byte(tt.head), tt.size), "r")

		if got != tt.want {
			t.Errorf("%s: fired = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestYARALoadAfterMatchStillMatches(t *testing.T) {
	s := loadYARA(t, `rule a { strings: $x = "aaa" condition: $x }`)

	if got := match(s, "aaa"); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("first match = %v", got)
	}

	if err := s.Load(strings.NewReader(`rule b { strings: $y = "bbb" $z = "ccc" condition: $y and $z }`), "more"); err != nil {
		t.Fatal(err)
	}

	if got := match(s, "bbb ccc aaa"); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("after a later Load = %v, want rules a and b", got)
	}
}

func TestYARARulesFromTwoLoadsShareAtomsAndStillMatch(t *testing.T) {
	s := loadYARA(t, `rule a { strings: $x = "abcdef" condition: $x }`)

	if err := s.Load(strings.NewReader(`rule b { strings: $y = "abcxyz" condition: $y }`), "more"); err != nil {
		t.Fatal(err)
	}

	for in, want := range map[string][]string{
		"abcdef":        {"a"},
		"abcxyz":        {"b"},
		"abcdef abcxyz": {"a", "b"},
		"abc":           nil,
	} {
		if got := match(s, in); !slices.Equal(got, want) {
			t.Errorf("%q matched %v, want %v", in, got, want)
		}
	}
}

func TestYARACancelledScanReturnsNothing(t *testing.T) {
	s := loadYARA(t, `rule a { condition: true }`)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if got := s.Match(ctx, []byte("x"), 1); len(got) != 0 {
		t.Errorf("a cancelled scan matched %v", got)
	}
}

func TestYARAPEDebugRecordKinds(t *testing.T) {
	build := func(sig string, nameAt int, name string, viaRVA bool, cut int) []byte {
		b := buildBigPE()
		le := binary.LittleEndian

		le.PutUint32(b[0x98+96+8*6:], 0x1700) // debug directory rva (file 0x900)
		le.PutUint32(b[0x98+96+8*6+4:], 28)
		le.PutUint32(b[0x900+12:], 2)

		if viaRVA {
			le.PutUint32(b[0x900+20:], 0x1800) // file 0xA00
		} else {
			le.PutUint32(b[0x900+24:], 0xA00)
		}

		copy(b[0xA00:], sig)
		copy(b[0xA00+nameAt:], name+"\x00")

		if cut > 0 {
			b = b[:0xA00+cut]
		}

		return b
	}

	for _, tt := range []struct {
		name string
		file []byte
		cond string
	}{
		{"pdb 2.0", build("NB10", 16, "a.pdb", false, 0), `pe.pdb_path == "a.pdb"`},
		{"mach-o style", build("MTOC", 20, "m.pdb", false, 0), `pe.pdb_path == "m.pdb"`},
		{"by address", build("RSDS", 24, "v.pdb", true, 0), `pe.pdb_path == "v.pdb"`},
		{"record cut before the name", build("RSDS", 24, "", false, 24), `pe.is_pe == 1 and not defined pe.pdb_path`},
		{"another kind", build("XXXX", 24, "x.pdb", false, 0), `pe.is_pe == 1 and not defined pe.pdb_path`},
	} {
		if !fires(t, `import "pe" rule r { condition: `+tt.cond+` }`, tt.file) {
			t.Errorf("%s: %s did not hold", tt.name, tt.cond)
		}
	}
}

// resourcePE is a PE with one resource found under the type key typ, the id 7
// and the language 0x409. Its data starts at file offset 0x700.
func resourcePE(typ, size uint32, data []byte) []byte {
	b := buildBigPE()
	le := binary.LittleEndian

	le.PutUint32(b[0x98+96+16:], 0x1400) // resource table rva
	le.PutUint32(b[0x98+96+20:], 0x800)

	d := b[0x600:]

	if typ&0x80000000 != 0 {
		le.PutUint16(d[12:], 1)
	} else {
		le.PutUint16(d[14:], 1)
	}

	le.PutUint32(d[16:], typ)
	le.PutUint32(d[20:], 0x80000020)

	le.PutUint16(d[0x20+14:], 1)
	le.PutUint32(d[0x30:], 7)
	le.PutUint32(d[0x34:], 0x80000040)

	le.PutUint16(d[0x40+14:], 1)
	le.PutUint32(d[0x50:], 0x409)
	le.PutUint32(d[0x54:], 0x60)

	le.PutUint32(d[0x60:], 0x1500)
	le.PutUint32(d[0x64:], size)

	le.PutUint16(d[0x100:], 3)
	copy(d[0x102:], "B\x00I\x00N\x00")

	copy(b[0x700:], data)

	return b
}

func TestYARAPEResourceNamesAreRawUTF16AndSizesAreFiltered(t *testing.T) {
	for _, tt := range []struct {
		name string
		file []byte
		cond string
	}{
		{"named type", resourcePE(0x80000100, 8, nil),
			`pe.number_of_resources == 1 and string.length(pe.resources[0].type_string) == 6 and not defined pe.resources[0].type and
			pe.resources[0].id == 7 and pe.resources[0].language == 0x409 and pe.resources[0].length == 8 and pe.resources[0].offset == 0x700`},
		{"numbered type", resourcePE(3, 8, nil), `pe.resources[0].type == 3 and not defined pe.resources[0].type_string`},
		{"no data", resourcePE(3, 0, nil), `pe.number_of_resources == 0`},
		{"absurd size", resourcePE(3, 0x40000000, nil), `pe.number_of_resources == 0`},
	} {
		if !fires(t, `import "pe" import "string" rule r { condition: `+tt.cond+` }`, tt.file) {
			t.Errorf("%s: %s did not hold", tt.name, tt.cond)
		}
	}

	// libyara stops reading a directory at an entry that has no data.
	b := resourcePE(3, 8, nil)
	le := binary.LittleEndian
	d := b[0x600:]

	le.PutUint16(d[14:], 2)
	le.PutUint32(d[16:], 1)
	le.PutUint32(d[20:], 0)
	le.PutUint32(d[24:], 3)
	le.PutUint32(d[28:], 0x80000020)

	if !fires(t, `import "pe" rule r { condition: pe.number_of_resources == 0 }`, b) {
		t.Error("the entries after one with no data are not read")
	}
}

// versionBlock builds one block of a version resource: its header, key, value
// and the blocks inside it.
func versionBlock(key string, valueLen, typ int, value []byte, kids ...[]byte) []byte {
	pad := func(b []byte) []byte {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}

		return b
	}

	b := make([]byte, 6)
	for _, c := range key + "\x00" {
		b = append(b, byte(c), 0)
	}

	b = pad(b)
	b = append(b, value...)

	for _, k := range kids {
		b = append(pad(b), k...)
	}

	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], uint16(valueLen))
	binary.LittleEndian.PutUint16(b[4:], uint16(typ))

	return b
}

func wide(s string) []byte {
	var out []byte

	for _, c := range s + "\x00" {
		out = append(out, byte(c), 0)
	}

	return out
}

func TestYARAPEVersionInfoIsReadLikeLibyara(t *testing.T) {
	info := versionBlock("VS_VERSION_INFO", 52, 0, make([]byte, 52),
		versionBlock("StringFileInfo", 0, 1, nil,
			versionBlock("040904B0", 0, 1, nil,
				versionBlock("CompanyName", 5, 1, wide("Acme")),
				versionBlock("ProductName", 7, 1, wide("Widget")),
				versionBlock("Comments", 0, 1, wide("kept?")))))

	b := resourcePE(16, uint32(len(info)), info)

	cond := `pe.number_of_version_infos == 3 and pe.version_info["CompanyName"] == "Acme" and pe.version_info["ProductName"] == "Widget" and
		pe.version_info_list[1].key == "ProductName" and pe.version_info_list[1].value == "Widget" and pe.version_info["Comments"] == ""`

	if !fires(t, `import "pe" rule r { condition: `+cond+` }`, b) {
		t.Errorf("version strings: %s did not hold", cond)
	}

	wrong := versionBlock("NOT_VERSION_INFO", 52, 0, make([]byte, 52))
	if !fires(t, `import "pe" rule r { condition: pe.number_of_resources == 1 and pe.number_of_version_infos == 0 }`, resourcePE(16, uint32(len(wrong)), wrong)) {
		t.Error("a version resource that does not start with VS_VERSION_INFO has no strings")
	}
}
