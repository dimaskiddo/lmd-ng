package clamav

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

// yfn evaluates a condition term. The bool is false when the value is unknown,
// which happens when the file was cut off before the answer could be found.
type yfn func(*yctx) (int64, bool)

// yparseFail unwinds the recursive-descent parser. A panic keeps the grammar
// free of error plumbing; parseRule recovers it.
type yparseFail struct{ err error }

// yskipErr marks a valid rule that uses a feature this engine leaves out.
type yskipErr struct{ reason string }

func (e yskipErr) Error() string { return "unsupported: " + e.reason }

type ymods struct {
	ascii, wide, nocase, fullword bool
}

type yparser struct {
	s    *YARAStore
	lx   *ylexer
	name string
	strs map[string]*yString
	list []*yString

	// loopVars holds the "for" variables in scope; an index is its slot in yctx.loop.
	loopVars []string

	// depth and nodes bound one condition: the rule file may be hostile, and a
	// run of "(" or a million "and" terms would overflow the stack, here or
	// when the condition is evaluated.
	depth, nodes int
}

const (
	maxCondDepth = 200
	maxCondNodes = 20000
)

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

func (s *YARAStore) parse(src, source string) {
	lx := &ylexer{src: src}

	for {
		t := lx.next()
		if t.kind == ytEOF {
			return
		}

		if t.kind == ytIdent && (t.text == "import" || t.text == "include") {
			lx.next()
			s.skip(t.text)

			continue
		}

		err := s.parseRule(lx, t)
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

func (s *YARAStore) parseRule(lx *ylexer, first ytok) (err error) {
	p := &yparser{s: s, lx: lx, strs: map[string]*yString{}}

	defer func() {
		if r := recover(); r != nil {
			// A bug in the parser must cost one rule, not the daemon.
			f, ok := r.(yparseFail)
			if !ok {
				f = yparseFail{fmt.Errorf("internal parser error: %v", r)}
			}

			if p.name != "" {
				s.skippedNames[p.name] = true
			}

			err = f.err
		}
	}()

	p.rule(first)

	return nil
}

func (p *yparser) rule(t ytok) {
	private := false

	for t.kind == ytIdent && (t.text == "private" || t.text == "global") {
		if t.text == "global" {
			p.unsupported("global")
		}

		private = true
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
			cond := p.expr()

			if t := p.lx.peek(); t.kind == ytIdent && stringOps[t.text] {
				p.unsupported("string operator")
			}

			p.expect("}")
			p.s.add(&yRule{name: p.name, private: private, cond: cond.fn, always: !cond.needsHit}, p.list)

			return

		default:
			p.fail("unknown section %q", sec.text)
		}
	}
}

var stringOps = map[string]bool{"matches": true, "contains": true, "icontains": true, "startswith": true, "endswith": true, "iequals": true, "istartswith": true, "iendswith": true}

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
			p.hex(str, body)
		default:
			p.regex(str, body, flags, m)
		}
	}
}

func (p *yparser) modifiers() ymods {
	var m ymods

	for t := p.lx.peek(); t.kind == ytIdent; t = p.lx.peek() {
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
		case "xor", "base64", "base64wide":
			p.unsupported(t.text)
		default:
			return m
		}

		p.lx.next()
	}

	return m
}

func (p *yparser) text(str *yString, body string, m ymods) {
	b, err := unescapeText(body)
	if err != nil || len(b) == 0 {
		p.fail("%s: bad text string", str.id)
	}

	if m.ascii || !m.wide {
		str.variants = append(str.variants, textVariant(str, b, false, m.nocase))
	}

	if m.wide {
		str.variants = append(str.variants, textVariant(str, b, true, m.nocase))
	}
}

// textVariant builds the pattern for a text string. A nocase letter matches on
// the byte with bit 0x20 ignored, which is exactly its two cases.
func textVariant(str *yString, text []byte, wide, nocase bool) *yVariant {
	run := make([]maskedByte, 0, len(text)*2)

	for _, b := range text {
		mb := maskedByte{value: b, mask: 0xFF}
		if nocase && (b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z') {
			mb = maskedByte{value: upper(b), mask: 0xDF}
		}

		run = append(run, mb)

		if wide {
			run = append(run, maskedByte{mask: 0xFF})
		}
	}

	pat := &bytePattern{elems: []element{{alts: [][]maskedByte{run}}}}
	pat.finish()

	return &yVariant{pat: pat, str: str, fixed: len(run), wide: wide, nocase: nocase}
}

func (p *yparser) hex(str *yString, body string) {
	var sb strings.Builder

	depth := 0

	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		case c == '[':
			end := strings.IndexByte(body[i:], ']')
			if end < 0 {
				p.fail("%s: unterminated jump", str.id)
			}

			inner := strings.ReplaceAll(strings.TrimSpace(body[i+1:i+end]), " ", "")

			switch n, err := strconv.Atoi(inner); {
			case depth > 0 && err == nil && n >= 0 && n <= 64:
				// A fixed jump inside an alternative is n wildcard bytes.
				sb.WriteString(strings.Repeat("??", n))
			case depth > 0:
				p.unsupported("hex form")
			case inner == "-":
				sb.WriteByte('*')
			default:
				sb.WriteString("{" + inner + "}")
			}

			i += end

		case c == '~':
			p.unsupported("hex not")
		case isHexChar(c) || c == '?' || c == '(' || c == ')' || c == '|':
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}

			sb.WriteByte(c)
		default:
			p.fail("%s: unexpected %q in hex string", str.id, c)
		}
	}

	pat, err := parseBytePattern(sb.String())
	if err != nil {
		p.unsupported("hex form")
	}

	str.variants = append(str.variants, &yVariant{pat: pat, str: str})
}

var highByteEscape = regexp.MustCompile(`\\x[89a-fA-F][0-9a-fA-F]`)

func (p *yparser) regex(str *yString, body, flags string, m ymods) {
	if m.wide {
		p.unsupported("wide regex")
	}

	for i := 0; i < len(body); i++ {
		if body[i] >= 0x80 {
			p.unsupported("regex bytes")
		}
	}

	if highByteEscape.MatchString(body) {
		p.unsupported("regex bytes")
	}

	prefix := ""
	if m.nocase || strings.Contains(flags, "i") {
		prefix += "(?i)"
	}

	if strings.Contains(flags, "s") {
		prefix += "(?s)"
	}

	re, err := regexp.Compile(prefix + body)
	if err != nil {
		p.unsupported("regex")
	}

	str.re = re

	if tree, err := syntax.Parse(prefix+body, syntax.Perl); err == nil {
		if lit, fold := regexLiteral(tree); len(lit) >= 3 {
			str.lit, str.litFold = lit, fold
		}
	}
}

// regexLiteral returns the longest literal every match of n must contain. For
// a case-insensitive one the bytes are lower-cased and fold is true.
func regexLiteral(n *syntax.Regexp) (lit []byte, fold bool) {
	switch n.Op {
	case syntax.OpLiteral:
		fold = n.Flags&syntax.FoldCase != 0
		lit = []byte(string(n.Rune))

		if fold {
			lit = bytes.ToLower(lit)
		}

		return lit, fold

	case syntax.OpCapture, syntax.OpPlus:
		return regexLiteral(n.Sub[0])

	case syntax.OpConcat:
		for _, sub := range n.Sub {
			if l, f := regexLiteral(sub); len(l) > len(lit) {
				lit, fold = l, f
			}
		}
	}

	return lit, fold
}
