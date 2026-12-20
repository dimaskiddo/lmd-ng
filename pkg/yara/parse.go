package yara

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/dimaskiddo/lmd-ng/pkg/bytepattern"
)

// yfn evaluates a condition term.
type yfn func(*yctx) yval

// yparseFail unwinds the recursive-descent parser. A panic keeps the grammar
// free of error plumbing; parseRule recovers it.
type yparseFail struct{ err error }

// yskipErr marks a valid rule that uses a feature this engine leaves out.
type yskipErr struct{ reason string }

func (e yskipErr) Error() string { return "unsupported: " + e.reason }

// yfile is the rule file being read: what it imported, and where it lives when
// its includes can be followed.
type yfile struct {
	ns      int
	imports map[string]bool
	bad     map[string]bool // imported modules this engine does not have

	dir, root string
	depth     int
	stack     []string
	budget    *int
}

func newYFile(ns int) *yfile {
	return &yfile{ns: ns, imports: map[string]bool{}, bad: map[string]bool{}}
}

type ymods struct {
	ascii, wide, nocase, fullword bool

	xor          bool
	xorLo, xorHi int

	b64, b64wide bool
	alphabet     string
}

type yparser struct {
	s    *Store
	lx   *ylexer
	file *yfile
	name string
	strs map[string]*yString
	list []*yString

	// loops holds the "for" variables in scope; anon the slots of enclosing
	// "for ... of" loops; slots is the next free slot of yctx.loop and nest
	// the loop depth.
	loops       []yloopVar
	anon        []int
	slots, nest int

	// vars counts the byte patterns this rule's strings have made so far, and
	// bytes how many bytes they hold.
	vars  int
	bytes int

	// depth and nodes bound one condition: the rule file may be hostile, and a
	// run of "(" or a million "and" terms would overflow the stack, here or
	// when the condition is evaluated.
	depth, nodes int
}

const (
	maxCondDepth = 200
	maxCondNodes = 20000

	// maxPatternBytes bounds the bytes all patterns of a store may hold. A
	// string stands for several patterns (xor keys, wide, base64 shifts), so a
	// hostile rule could otherwise ask for gigabytes from a file that is small.
	maxPatternBytes = 64 << 20
)

// charge counts n more pattern bytes against the store's budget, before they
// are made.
func (p *yparser) charge(n int) {
	if p.bytes += n; p.bytes < 0 || p.s.nbytes+p.bytes > maxPatternBytes {
		p.unsupported("too many strings")
	}
}

func (p *yparser) enter() {
	if p.depth++; p.depth > maxCondDepth {
		p.fail("condition nested too deeply")
	}
}

func (p *yparser) leave() { p.depth-- }

func (p *yparser) grow() {
	if p.nodes++; p.nodes > maxCondNodes {
		p.fail("condition too large")
	}
}

func (p *yparser) fail(format string, a ...any) { panic(yparseFail{fmt.Errorf(format, a...)}) }

func (p *yparser) unsupported(reason string) { panic(yparseFail{yskipErr{reason}}) }

func (p *yparser) expect(punct string) {
	if t := p.lx.next(); t.kind != ytPunct || t.text != punct {
		p.fail("expected %q, found %q", punct, t.text)
	}
}

func (p *yparser) isIdent(word string) bool {
	t := p.lx.peek()
	return t.kind == ytIdent && t.text == word
}

func (p *yparser) isPunct(text string) bool {
	t := p.lx.peek()
	return t.kind == ytPunct && t.text == text
}

func (s *Store) parse(src, source string, f *yfile) {
	lx := &ylexer{src: src}

	for {
		t := lx.next()
		if t.kind == ytEOF {
			return
		}

		if t.kind == ytIdent && t.text == "import" {
			s.importModule(lx.next(), f)
			continue
		}

		if t.kind == ytIdent && t.text == "include" {
			s.include(lx.next(), f, source)
			continue
		}

		err := s.parseRule(lx, t, f)
		if err == nil {
			continue
		}

		var sk yskipErr
		if errors.As(err, &sk) {
			s.skip(sk.reason)
		} else {
			s.skip("syntax")
			slog.Warn("YARA rule skipped, syntax error", "source", source, "line", lx.lineAt(lx.pos), "error", err)
		}

		lx.resync(t.pos + 1)
	}
}

// importModule enables a module this engine has. One it lacks is remembered, so
// the rules that use it are skipped by name rather than failing to parse.
func (s *Store) importModule(t ytok, f *yfile) {
	if t.kind != ytStr {
		s.skip("syntax")
		slog.Debug("YARA import without a module name", "found", t.text)

		return
	}

	if ymodules[t.text] != nil {
		f.imports[t.text] = true
		return
	}

	f.bad[t.text] = true
}

func (s *Store) parseRule(lx *ylexer, first ytok, f *yfile) (err error) {
	p := &yparser{s: s, lx: lx, file: f, strs: map[string]*yString{}}

	defer func() {
		if r := recover(); r != nil {
			// A bug in the parser must cost one rule, not the daemon.
			fail, ok := r.(yparseFail)
			if !ok {
				fail = yparseFail{fmt.Errorf("internal parser error: %v", r)}
			}

			if p.name != "" {
				s.skippedNames[p.name] = true
			}

			err = fail.err
		}
	}()

	p.rule(first)

	return nil
}

func (p *yparser) rule(t ytok) {
	private, global := false, false

	for t.kind == ytIdent && (t.text == "private" || t.text == "global") {
		if t.text == "global" {
			global = true
		} else {
			private = true
		}

		t = p.lx.next()
	}

	if t.kind != ytIdent || t.text != "rule" {
		p.fail("expected \"rule\", found %q", t.text)
	}

	nameTok := p.lx.next()
	if nameTok.kind != ytIdent {
		p.fail("rule name expected")
	}

	if p.s.byName[nameTok.text] != nil {
		p.unsupported("duplicate")
	}

	p.name = nameTok.text

	if p.isPunct(":") {
		p.lx.next()

		for p.lx.peek().kind == ytIdent {
			p.lx.next()
		}
	}

	p.expect("{")

	for {
		sec := p.lx.next()
		if sec.kind != ytIdent {
			p.fail("section expected, found %q", sec.text)
		}

		p.expect(":")

		switch sec.text {
		case "meta":
			for t := p.lx.peek(); !(t.kind == ytIdent && (t.text == "strings" || t.text == "condition")); t = p.lx.peek() {
				if t.kind == ytEOF {
					p.fail("unexpected end of file in meta")
				}

				p.lx.next()
			}

		case "strings":
			p.stringsSection()

		case "condition":
			cond := p.condition(p.expr())

			p.expect("}")
			p.s.add(&yRule{name: p.name, private: private, global: global, ns: p.file.ns, cond: cond.fn, always: !cond.needsHit}, p.list)
			p.s.nbytes += p.bytes

			return

		default:
			p.fail("unknown section %q", sec.text)
		}
	}
}

func (p *yparser) stringsSection() {
	for p.lx.peek().kind == ytStrID {
		id := p.lx.next().text

		p.expect("=")

		kind, body, flags, err := p.lx.rawValue()
		if err != nil {
			p.fail("%s: %v", id, err)
		}

		m := p.modifiers()

		str := &yString{id: id, gidx: p.s.nstr, fullword: m.fullword}
		p.s.nstr++

		if id != "$" {
			if p.strs[id] != nil {
				p.fail("duplicate string %s", id)
			}

			p.strs[id] = str
		}

		p.list = append(p.list, str)

		switch kind {
		case '"':
			p.text(str, body, m)
		case '{':
			if m.ascii || m.wide || m.nocase || m.fullword || m.xor || m.b64 || m.b64wide {
				p.fail("%s: a hex string takes no modifier but private", id)
			}

			p.hex(str, body)
		default:
			if m.xor || m.b64 || m.b64wide {
				p.fail("%s: a regular expression cannot be xor or base64", id)
			}

			p.regex(str, body, flags, m)
		}

		if p.vars += len(str.variants); p.s.nvar+p.vars > maxYARAVariants {
			p.unsupported("too many strings")
		}
	}
}

func (p *yparser) number() int {
	t := p.lx.next()
	if t.kind != ytNum {
		p.fail("a number was expected, found %q", t.text)
	}

	return int(min(t.num, 1<<20))
}

func (p *yparser) modifiers() ymods {
	var m ymods

	seen := map[string]bool{}

	for t := p.lx.peek(); t.kind == ytIdent; t = p.lx.peek() {
		switch t.text {
		case "ascii", "wide", "nocase", "fullword", "private", "xor", "base64", "base64wide":
		default:
			return m.checked(p)
		}

		if seen[t.text] {
			p.fail("duplicate modifier %s", t.text)
		}

		seen[t.text] = true

		p.lx.next()

		switch t.text {
		case "ascii":
			m.ascii = true
		case "wide":
			m.wide = true
		case "nocase":
			m.nocase = true
		case "fullword":
			m.fullword = true
		case "private":
		case "xor":
			m.xor, m.xorLo, m.xorHi = true, 0, 255

			if p.isPunct("(") {
				p.lx.next()

				m.xorLo = p.number()
				m.xorHi = m.xorLo

				if p.isPunct("-") {
					p.lx.next()

					m.xorHi = p.number()
				}

				p.expect(")")

				if m.xorLo > m.xorHi || m.xorHi > 255 {
					p.fail("invalid xor range")
				}
			}
		case "base64", "base64wide":
			m.b64 = m.b64 || t.text == "base64"
			m.b64wide = m.b64wide || t.text == "base64wide"

			if p.isPunct("(") {
				p.lx.next()

				a := p.lx.next()
				if a.kind != ytStr {
					p.fail("a base64 alphabet was expected")
				}

				b, err := unescapeText(a.text)
				if err != nil || len(b) != 64 {
					p.fail("a base64 alphabet must be 64 bytes")
				}

				if m.alphabet != "" && m.alphabet != string(b) {
					p.fail("a string cannot have two base64 alphabets")
				}

				m.alphabet = string(b)

				p.expect(")")
			}
		}
	}

	return m.checked(p)
}

// checked refuses the modifier combinations YARA refuses.
func (m ymods) checked(p *yparser) ymods {
	if m.xor && (m.nocase || m.b64 || m.b64wide) {
		p.fail("xor cannot be combined with nocase or base64")
	}

	if (m.b64 || m.b64wide) && (m.nocase || m.fullword || m.wide || m.ascii) {
		p.fail("base64 cannot be combined with nocase, fullword, ascii or wide")
	}

	return m
}

func (p *yparser) text(str *yString, body string, m ymods) {
	b, err := unescapeText(body)
	if err != nil || len(b) == 0 {
		p.fail("%s: bad text string", str.id)
	}

	switch {
	case m.xor:
		p.charge(len(b) * (m.xorHi - m.xorLo + 1) * 3)
	case m.b64 || m.b64wide:
		p.charge(len(b) * 8)
	default:
		p.charge(len(b) * 3)
	}

	switch {
	case m.xor:
		if m.ascii || !m.wide {
			p.xorVariants(str, b, false, m)
		}

		if m.wide {
			p.xorVariants(str, widen(b), true, m)
		}

	case m.b64 || m.b64wide:
		alpha := m.alphabet
		if alpha == "" {
			alpha = base64Alphabet
		}

		for i := 0; i < 3; i++ {
			enc := base64Slice(b, i, alpha)
			if len(enc) == 0 {
				p.fail("%s: too short for base64", str.id)
			}

			if m.b64 {
				str.variants = append(str.variants, literalVariant(str, enc, false, false))
			}

			if m.b64wide {
				str.variants = append(str.variants, literalVariant(str, widen(enc), true, false))
			}
		}

	default:
		if m.ascii || !m.wide {
			str.variants = append(str.variants, literalVariant(str, b, false, m.nocase))
		}

		if m.wide {
			str.variants = append(str.variants, literalVariant(str, widen(b), true, m.nocase))
		}
	}
}

// xorVariants adds the string once for every key of the xor range.
func (p *yparser) xorVariants(str *yString, raw []byte, wide bool, m ymods) {
	for k := m.xorLo; k <= m.xorHi; k++ {
		x := make([]byte, len(raw))
		for i, b := range raw {
			x[i] = b ^ byte(k)
		}

		str.variants = append(str.variants, literalVariant(str, x, wide, false))
	}
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// base64Slice is the base64 text of in, as it appears when in starts i bytes
// into a three-byte group. The characters that also hold bits of the bytes
// before and after in are left out, as YARA does.
func base64Slice(in []byte, i int, alphabet string) []byte {
	padded := append(make([]byte, i), in...)
	out := make([]byte, 0, len(padded)*4/3+1)

	var acc uint32

	bits := 0

	for _, b := range padded {
		acc = acc<<8 | uint32(b)
		bits += 8

		for bits >= 6 {
			out = append(out, alphabet[(acc>>(bits-6))&63])
			bits -= 6
		}

		acc &= 1<<bits - 1
	}

	start := (8*i + 5) / 6
	if start >= len(out) {
		return nil
	}

	return out[start:]
}

// widen interleaves a zero byte after every byte.
func widen(b []byte) []byte {
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, c, 0)
	}

	return out
}

// literalVariant is a string of fixed bytes; wide only tells fullword to look
// for zero bytes around it. A nocase letter matches on the byte with bit 0x20
// ignored, which is exactly its two cases.
func literalVariant(str *yString, raw []byte, wide, nocase bool) *yVariant {
	run := make([]bytepattern.MaskedByte, len(raw))

	for i, b := range raw {
		run[i] = bytepattern.MaskedByte{Value: b, Mask: 0xFF}
		if nocase && (b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z') {
			run[i] = bytepattern.MaskedByte{Value: upper(b), Mask: 0xDF}
		}
	}

	pat := bytepattern.FromRun(run)

	return &yVariant{pat: pat, str: str, fixed: len(run), wide: wide, nocase: nocase}
}

func isHexChar(c byte) bool {
	_, ok := bytepattern.HexDigit(c)
	return ok
}

var errHexForm = errors.New("hex form not supported")

// hexSyntax rewrites a YARA hex string as the byte-pattern syntax: comments
// and spaces go, "[a-b]" becomes a gap, and a jump inside an alternation is
// spelled out as wildcard alternatives.
func hexSyntax(body string) (string, error) {
	var sb strings.Builder

	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':

		case c == '/' && i+1 < len(body) && body[i+1] == '/':
			end := strings.IndexByte(body[i:], '\n')
			if end < 0 {
				i = len(body)
			} else {
				i += end
			}

		case c == '/' && i+1 < len(body) && body[i+1] == '*':
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				return "", fmt.Errorf("unterminated comment in hex string")
			}

			i += end + 3

		case c == '[':
			end := strings.IndexByte(body[i:], ']')
			if end < 0 {
				return "", fmt.Errorf("unterminated jump")
			}

			lo, hi, err := hexJump(body[i+1 : i+end])
			if err != nil {
				return "", err
			}

			switch {
			case lo == 0 && hi < 0:
				sb.WriteByte('*')
			case hi < 0:
				fmt.Fprintf(&sb, "{%d-}", lo)
			case lo == hi:
				fmt.Fprintf(&sb, "{%d}", lo)
			default:
				fmt.Fprintf(&sb, "{%d-%d}", lo, hi)
			}

			i += end

		case c == '(':
			end := strings.IndexByte(body[i:], ')')
			if end < 0 {
				return "", fmt.Errorf("unterminated alternation")
			}

			group, err := hexGroup(body[i+1 : i+end])
			if err != nil {
				return "", err
			}

			sb.WriteString(group)

			i += end

		case c == '~' || isHexChar(c) || c == '?':
			sb.WriteByte(c)

		default:
			return "", fmt.Errorf("unexpected %q in hex string", c)
		}
	}

	out := sb.String()

	// YARA refuses a jump at either end: it would match anything.
	if strings.HasPrefix(out, "{") || strings.HasPrefix(out, "*") || strings.HasSuffix(out, "}") || strings.HasSuffix(out, "*") {
		return "", fmt.Errorf("a hex string cannot start or end with a jump")
	}

	return out, nil
}

// hexJump decodes the inside of "[...]": n, n-m, n- or -; hi < 0 is unbounded.
func hexJump(inner string) (lo, hi int, err error) {
	inner = strings.ReplaceAll(strings.TrimSpace(inner), " ", "")

	a, b, found := strings.Cut(inner, "-")
	if !found {
		n, err := strconv.Atoi(a)
		if err != nil || n < 0 || n > bytepattern.MaxGap {
			return 0, 0, fmt.Errorf("invalid jump [%s]", inner)
		}

		return n, n, nil
	}

	if a != "" {
		if lo, err = strconv.Atoi(a); err != nil || lo < 0 || lo > bytepattern.MaxGap {
			return 0, 0, fmt.Errorf("invalid jump [%s]", inner)
		}
	}

	if b == "" {
		return lo, -1, nil
	}

	if hi, err = strconv.Atoi(b); err != nil || hi < lo || hi > bytepattern.MaxGap {
		return 0, 0, fmt.Errorf("invalid jump [%s]", inner)
	}

	return lo, hi, nil
}

// hexGroup expands the branches of one alternation into plain byte alternatives.
func hexGroup(inner string) (string, error) {
	var all []string

	for _, branch := range strings.Split(inner, "|") {
		alts := []string{""}

		for i := 0; i < len(branch); i++ {
			switch c := branch[i]; {
			case c == ' ' || c == '\t' || c == '\r' || c == '\n':

			case c == '[':
				end := strings.IndexByte(branch[i:], ']')
				if end < 0 {
					return "", fmt.Errorf("unterminated jump")
				}

				lo, hi, err := hexJump(branch[i+1 : i+end])
				if err != nil {
					return "", err
				}

				if hi < 0 || hi > 64 || len(alts)*(hi-lo+1) > bytepattern.MaxAlternates {
					return "", errHexForm
				}

				var next []string

				for _, a := range alts {
					for n := lo; n <= hi; n++ {
						next = append(next, a+strings.Repeat("??", n))
					}
				}

				alts = next
				i += end

			case isHexChar(c) || c == '?':
				for k := range alts {
					alts[k] += string(c)
				}

			default:
				return "", errHexForm
			}
		}

		all = append(all, alts...)

		if len(all) > bytepattern.MaxAlternates {
			return "", errHexForm
		}
	}

	return "(" + strings.Join(all, "|") + ")", nil
}

func (p *yparser) hex(str *yString, body string) {
	p.charge(len(body))

	src, err := hexSyntax(body)
	if err != nil {
		if errors.Is(err, errHexForm) {
			p.unsupported("hex form")
		}

		p.fail("%s: %v", str.id, err)
	}

	pat, err := bytepattern.ParseOptions(src, bytepattern.Options{AllowNot: true})
	if err != nil {
		slog.Debug("YARA hex string skipped", "string", str.id, "error", err)
		p.unsupported("hex form")
	}

	str.variants = append(str.variants, &yVariant{pat: pat, str: str})
}

func (p *yparser) regex(str *yString, body, flags string, m ymods) {
	rx, err := compileYRegex(body, m.nocase || strings.Contains(flags, "i"), strings.Contains(flags, "s"))
	if err != nil {
		if errors.Is(err, errRegexNocaseBytes) {
			p.unsupported("regex bytes")
		}

		slog.Debug("YARA regular expression skipped", "string", str.id, "error", err)
		p.unsupported("regex")
	}

	// A wide string is matched run by run, which cannot honour an anchor or a word edge.
	if m.wide && rx.anchored {
		p.unsupported("regex wide anchor")
	}

	str.rx = rx
	str.reASCII = m.ascii || !m.wide
	str.reWide = m.wide
}
