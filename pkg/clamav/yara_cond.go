package clamav

import (
	"math"
	"slices"
	"strings"
)

// yexpr is a compiled term. needsHit means the term is false whenever none of
// the rule's strings matched, which lets the matcher skip rules with no hits.
type yexpr struct {
	fn       yfn
	needsHit bool

	// count is set for "#a": on a cut-off buffer its value is only a lower
	// bound, which still settles "#a >= n" as true.
	count func(*yctx) int64
}

func plain(f yfn) yexpr { return yexpr{fn: f} }

func constant(n int64) yexpr { return plain(func(*yctx) (int64, bool) { return n, true }) }

func b2i(b bool) int64 {
	if b {
		return 1
	}

	return 0
}

// expr parses a condition. Unknown values follow YARA's three-valued logic: a
// false operand settles "and", a true one settles "or", and anything else that
// touches an unknown stays unknown.
func (p *yparser) expr() yexpr {
	l := p.and()

	for p.isIdent("or") {
		p.lx.next()
		p.grow()

		prev, r := l, p.and()

		l = yexpr{needsHit: prev.needsHit && r.needsHit, fn: func(c *yctx) (int64, bool) {
			a, ad := prev.fn(c)
			if ad && a != 0 {
				return 1, true
			}

			b, bd := r.fn(c)
			if bd && b != 0 {
				return 1, true
			}

			return 0, ad && bd
		}}
	}

	return l
}

func (p *yparser) and() yexpr {
	l := p.not()

	for p.isIdent("and") {
		p.lx.next()
		p.grow()

		prev, r := l, p.not()

		l = yexpr{needsHit: prev.needsHit || r.needsHit, fn: func(c *yctx) (int64, bool) {
			a, ad := prev.fn(c)
			if ad && a == 0 {
				return 0, true
			}

			b, bd := r.fn(c)
			if bd && b == 0 {
				return 0, true
			}

			return 1, ad && bd
		}}
	}

	return l
}

func (p *yparser) not() yexpr {
	if !p.isIdent("not") {
		return p.cmp()
	}

	p.lx.next()
	p.grow()
	p.enter()

	e := p.not()

	p.leave()

	return plain(func(c *yctx) (int64, bool) {
		v, d := e.fn(c)
		return b2i(v == 0), d
	})
}

type yop func(a, b int64) (int64, bool)

func (p *yparser) level(next func() yexpr, ops map[string]yop) yexpr {
	l := next()

	for {
		t := p.lx.peek()

		f, ok := ops[t.text]
		if t.kind != ytPunct || !ok {
			return l
		}

		p.lx.next()
		p.grow()

		prev, r := l, next()
		atLeast := prev.count != nil && (t.text == ">" || t.text == ">=")

		l = plain(func(c *yctx) (int64, bool) {
			a, ad := prev.fn(c)
			b, bd := r.fn(c)

			if !ad && atLeast && bd {
				// Cut off: the real count is at least what was seen.
				if v, ok := f(prev.count(c), b); ok && v != 0 {
					return 1, true
				}
			}

			if !ad || !bd {
				return 0, false
			}

			return f(a, b)
		})
	}
}

var cmpOps = map[string]yop{
	"==": func(a, b int64) (int64, bool) { return b2i(a == b), true },
	"!=": func(a, b int64) (int64, bool) { return b2i(a != b), true },
	"<":  func(a, b int64) (int64, bool) { return b2i(a < b), true },
	"<=": func(a, b int64) (int64, bool) { return b2i(a <= b), true },
	">":  func(a, b int64) (int64, bool) { return b2i(a > b), true },
	">=": func(a, b int64) (int64, bool) { return b2i(a >= b), true },
}

var (
	orOps  = map[string]yop{"|": func(a, b int64) (int64, bool) { return a | b, true }}
	xorOps = map[string]yop{"^": func(a, b int64) (int64, bool) { return a ^ b, true }}
	andOps = map[string]yop{"&": func(a, b int64) (int64, bool) { return a & b, true }}

	shiftOps = map[string]yop{
		"<<": func(a, b int64) (int64, bool) { return shift(a, b, true), b >= 0 },
		">>": func(a, b int64) (int64, bool) { return shift(a, b, false), b >= 0 },
	}

	addOps = map[string]yop{
		"+": func(a, b int64) (int64, bool) { return a + b, true },
		"-": func(a, b int64) (int64, bool) { return a - b, true },
	}

	mulOps = map[string]yop{
		"*":  func(a, b int64) (int64, bool) { return a * b, true },
		"\\": func(a, b int64) (int64, bool) { return safeDiv(a, b, false) },
		"%":  func(a, b int64) (int64, bool) { return safeDiv(a, b, true) },
	}
)

func shift(a, b int64, left bool) int64 {
	switch {
	case b < 0:
		return 0
	case b > 63:
		return 0
	case left:
		return a << uint(b)
	}

	return a >> uint(b)
}

func safeDiv(a, b int64, mod bool) (int64, bool) {
	if b == 0 {
		return 0, false
	}

	if mod {
		return a % b, true
	}

	return a / b, true
}

func (p *yparser) cmp() yexpr   { return p.level(p.bitOr, cmpOps) }
func (p *yparser) bitOr() yexpr { return p.level(p.bitXor, orOps) }
func (p *yparser) bitXor() yexpr {
	return p.level(p.bitAnd, xorOps)
}
func (p *yparser) bitAnd() yexpr { return p.level(p.shifts, andOps) }
func (p *yparser) shifts() yexpr { return p.level(p.sum, shiftOps) }
func (p *yparser) sum() yexpr    { return p.level(p.product, addOps) }
func (p *yparser) product() yexpr {
	return p.level(p.unary, mulOps)
}

func (p *yparser) unary() yexpr {
	switch {
	case p.isPunct("-"):
		p.lx.next()
		p.grow()
		p.enter()

		e := p.unary()

		p.leave()

		return plain(func(c *yctx) (int64, bool) { v, d := e.fn(c); return -v, d })

	case p.isPunct("~"):
		p.lx.next()
		p.grow()
		p.enter()

		e := p.unary()

		p.leave()

		return plain(func(c *yctx) (int64, bool) { v, d := e.fn(c); return ^v, d })
	}

	return p.primary()
}

var intReaders = map[string]struct {
	width        int
	signed, bigE bool
}{
	"uint8": {1, false, false}, "uint16": {2, false, false}, "uint32": {4, false, false},
	"int8": {1, true, false}, "int16": {2, true, false}, "int32": {4, true, false},
	"uint16be": {2, false, true}, "uint32be": {4, false, true},
	"int16be": {2, true, true}, "int32be": {4, true, true},
}

func readInt(data []byte, off int64, width int, signed, bigE bool) (int64, bool) {
	if off < 0 || off > int64(len(data))-int64(width) {
		return 0, false
	}

	var v uint64

	for i := 0; i < width; i++ {
		b := data[int(off)+i]
		if bigE {
			v = v<<8 | uint64(b)
		} else {
			v |= uint64(b) << (8 * i)
		}
	}

	if signed {
		bits := uint(width * 8)
		return int64(v<<(64-bits)) >> (64 - bits), true
	}

	return int64(v), true
}

func (p *yparser) lookup(id string) *yString {
	str := p.strs[id]
	if str == nil {
		p.fail("undefined string %s", id)
	}

	return str
}

func (p *yparser) primary() yexpr {
	t := p.lx.next()

	switch t.kind {
	case ytNum:
		if p.isIdent("of") {
			return p.of(yquant{kind: qCount, n: t.num})
		}

		return constant(t.num)

	case ytStrID:
		return p.stringTest(p.lookup(t.text))

	case ytCount:
		str := p.lookup("$" + t.text[1:])
		str.needOff = true

		if p.isIdent("in") {
			p.unsupported("count in range")
		}

		n := func(c *yctx) int64 { return int64(len(c.hits[str.gidx])) }

		return yexpr{count: n, fn: func(c *yctx) (int64, bool) { return n(c), !c.trunc }}

	case ytOffset:
		return p.offsetOf(p.lookup("$" + t.text[1:]))

	case ytLength:
		p.unsupported("match length operator")

	case ytPunct:
		if t.text == "(" {
			p.enter()

			e := p.expr()

			p.leave()
			p.expect(")")

			return e
		}

	case ytIdent:
		return p.word(t)
	}

	p.fail("unexpected %q in condition", t.text)

	return yexpr{}
}

// offsetOf handles "@a" (first match) and "@a[n]" (nth match, from 1). Match
// sorts every string's offsets before any condition runs.
func (p *yparser) offsetOf(str *yString) yexpr {
	str.needOff = true

	nth := constant(1)

	if p.isPunct("[") {
		p.lx.next()
		nth = p.expr()
		p.expect("]")
	}

	return plain(func(c *yctx) (int64, bool) {
		n, d := nth.fn(c)
		if !d {
			return 0, false
		}

		offs := c.hits[str.gidx]

		if n < 1 || n > int64(len(offs)) {
			return 0, false
		}

		return int64(offs[n-1]), true
	})
}

func (p *yparser) word(t ytok) yexpr {
	switch t.text {
	case "filesize":
		return plain(func(c *yctx) (int64, bool) { return c.size, c.size >= 0 })
	case "true":
		return constant(1)
	case "false":
		return constant(0)
	case "for":
		return p.forLoop()
	case "entrypoint", "defined":
		p.unsupported(t.text)
	}

	if q, ok := quantWords[t.text]; ok {
		return p.of(q)
	}

	if slot := slices.Index(p.loopVars, t.text); slot >= 0 {
		return plain(func(c *yctx) (int64, bool) { return c.loop[slot], true })
	}

	if r, ok := intReaders[t.text]; ok {
		p.expect("(")
		off := p.expr()
		p.expect(")")

		return plain(func(c *yctx) (int64, bool) {
			o, d := off.fn(c)
			if !d {
				return 0, false
			}

			return readInt(c.data, o, r.width, r.signed, r.bigE)
		})
	}

	if r := p.s.byName[t.text]; r != nil {
		idx := r.idx
		return plain(func(c *yctx) (int64, bool) { return b2i(c.rules[idx]), true })
	}

	if p.s.skippedNames[t.text] {
		p.unsupported("dependency")
	}

	if p.isPunct(".") || p.isPunct("[") || p.isPunct("(") {
		p.unsupported("module")
	}

	p.fail("undefined identifier %q", t.text)

	return yexpr{}
}

// stringTest handles "$a", "$a at e" and "$a in (lo..hi)".
func (p *yparser) stringTest(str *yString) yexpr {
	found := func(c *yctx) (int64, bool) {
		if len(c.hits[str.gidx]) > 0 {
			return 1, true
		}

		return 0, !c.trunc
	}

	switch {
	case p.isIdent("at"):
		p.lx.next()
		str.needOff = true
		at := p.bitOr()

		return yexpr{needsHit: true, fn: func(c *yctx) (int64, bool) {
			want, d := at.fn(c)
			if !d {
				return 0, false
			}

			for _, o := range c.hits[str.gidx] {
				if int64(o) == want {
					return 1, true
				}
			}

			return 0, !c.trunc
		}}

	case p.isIdent("in"):
		p.lx.next()
		str.needOff = true

		p.expect("(")
		lo := p.bitOr()
		p.expect("..")
		hi := p.bitOr()
		p.expect(")")

		return yexpr{needsHit: true, fn: func(c *yctx) (int64, bool) {
			l, ld := lo.fn(c)
			h, hd := hi.fn(c)

			if !ld || !hd {
				return 0, false
			}

			for _, o := range c.hits[str.gidx] {
				if int64(o) >= l && int64(o) <= h {
					return 1, true
				}
			}

			return 0, !c.trunc
		}}
	}

	return yexpr{needsHit: true, fn: found}
}

type yquantKind int

const (
	qAll yquantKind = iota
	qCount
	qNone
)

type yquant struct {
	kind yquantKind
	n    int64
}

var quantWords = map[string]yquant{
	"all":  {kind: qAll},
	"any":  {kind: qCount, n: 1},
	"none": {kind: qNone},
}

// needsHit reports whether the quantifier is false when every member is false.
func (q yquant) needsHit() bool { return q.kind == qAll || q.kind == qCount && q.n >= 1 }

// decide settles the quantifier from how many of total members were true and
// how many are unknown. Like YARA, an empty set is never true.
func (q yquant) decide(yes, unknown, total int64) (int64, bool) {
	if total == 0 {
		return 0, true
	}

	need := q.n

	switch q.kind {
	case qAll:
		need = total
	case qNone:
		if yes > 0 {
			return 0, true
		}

		return 1, unknown == 0
	}

	switch {
	case yes >= need:
		return 1, true
	case yes+unknown >= need:
		return 0, false
	}

	return 0, true
}

// yitem yields the i-th value a loop variable takes.
type yitem func(c *yctx, i int64) (int64, bool)

// run evaluates body once per item (slot holds the loop variable) and stops as
// soon as the answer is settled. A rule that spends maxLoopSteps is unknown.
func (q yquant) run(c *yctx, slot int, body yexpr, n int64, item yitem) (int64, bool) {
	var yes, unknown int64

	for i := range n {
		if c.steps++; c.steps > maxLoopSteps {
			return 0, false
		}

		v, d := item(c, i)
		if d {
			c.loop[slot] = v
			v, d = body.fn(c)
		}

		switch {
		case !d:
			unknown++
		case v != 0:
			yes++
		}

		switch no := i + 1 - yes - unknown; {
		case q.kind == qNone && yes > 0, q.kind == qAll && no > 0:
			return 0, true
		case q.kind == qCount && yes >= q.n:
			return 1, true
		}
	}

	return q.decide(yes, unknown, n)
}

// rangeLen counts lo..hi, capped so a huge range cannot overflow; the step
// budget ends such a loop long before the cap matters.
func rangeLen(lo, hi int64) int64 {
	if hi < lo {
		return 0
	}

	if span := uint64(hi) - uint64(lo); span < math.MaxInt64 {
		return int64(span) + 1
	}

	return math.MaxInt64
}

// forLoop parses "for Q i in (lo..hi) : ( body )" and the list form
// "in (a, b, ...)". Loops over strings or module data are skipped.
func (p *yparser) forLoop() yexpr {
	p.grow()

	q := p.forQuantifier()

	v := p.lx.next()
	if v.kind != ytIdent {
		p.unsupported("for")
	}

	if v.text == "of" {
		p.unsupported("for of")
	}

	if p.isPunct(",") {
		p.unsupported("module")
	}

	if !p.isIdent("in") {
		p.fail("expected \"in\" in a for loop")
	}

	p.lx.next()

	if !p.isPunct("(") {
		p.unsupported("module")
	}

	p.lx.next()

	slot := len(p.loopVars)
	if slot >= maxLoopNest {
		p.fail("loops nested too deeply")
	}

	if slices.Contains(p.loopVars, v.text) {
		p.fail("duplicate loop variable %s", v.text)
	}

	first, hi, items := p.bitOr(), yexpr{}, []yexpr(nil)
	isRange := p.isPunct("..")

	if isRange {
		p.lx.next()

		hi = p.bitOr()
	} else {
		items = []yexpr{first}

		for p.isPunct(",") {
			p.lx.next()
			p.grow()

			items = append(items, p.bitOr())
		}
	}

	p.expect(")")
	p.expect(":")
	p.expect("(")

	p.loopVars = append(p.loopVars, v.text)
	p.enter()

	body := p.expr()

	p.leave()

	p.loopVars = p.loopVars[:slot]
	p.expect(")")

	needsHit := body.needsHit && q.needsHit()

	if !isRange {
		return yexpr{needsHit: needsHit, fn: func(c *yctx) (int64, bool) {
			return q.run(c, slot, body, int64(len(items)), func(c *yctx, i int64) (int64, bool) { return items[i].fn(c) })
		}}
	}

	return yexpr{needsHit: needsHit, fn: func(c *yctx) (int64, bool) {
		lo, ld := first.fn(c)
		if !ld {
			return 0, false
		}

		h, hd := hi.fn(c)
		if hd {
			return q.run(c, slot, body, rangeLen(lo, h), func(_ *yctx, i int64) (int64, bool) { return lo + i, true })
		}

		// A cut-off "#a" is a lower bound, so a hit among the first matches
		// still settles "any" and "N" as true.
		if hi.count == nil || q.kind != qCount {
			return 0, false
		}

		if v, d := q.run(c, slot, body, rangeLen(lo, hi.count(c)), func(_ *yctx, i int64) (int64, bool) { return lo + i, true }); d && v != 0 {
			return 1, true
		}

		return 0, false
	}}
}

func (p *yparser) forQuantifier() yquant {
	t := p.lx.next()

	switch {
	case t.kind == ytNum && t.num == 0:
		return yquant{kind: qNone}
	case t.kind == ytNum:
		return yquant{kind: qCount, n: t.num}
	}

	if q, ok := quantWords[t.text]; ok && t.kind == ytIdent {
		return q
	}

	p.unsupported("for")

	return yquant{}
}

// of parses what follows "of": "them" or a parenthesised list of string ids,
// each optionally ending in * to take every string with that prefix.
func (p *yparser) of(q yquant) yexpr {
	if t := p.lx.next(); t.kind != ytIdent || t.text != "of" {
		p.fail("expected \"of\"")
	}

	var set []*yString

	switch t := p.lx.next(); {
	case t.kind == ytIdent && t.text == "them":
		set = p.list

	case t.kind == ytPunct && t.text == "(":
		for {
			id := p.lx.next()
			if id.kind != ytStrID {
				p.unsupported("rule set")
			}

			if p.isPunct("*") {
				p.lx.next()

				for _, s := range p.list {
					if strings.HasPrefix(s.id, id.text) {
						set = append(set, s)
					}
				}
			} else {
				set = append(set, p.lookup(id.text))
			}

			if p.isPunct(",") {
				p.lx.next()
				continue
			}

			p.expect(")")

			break
		}

	default:
		p.fail("expected \"them\" or a list after \"of\"")
	}

	if len(set) == 0 {
		p.fail("empty string set")
	}

	return yexpr{needsHit: q.needsHit(), fn: func(c *yctx) (int64, bool) {
		var yes, unknown int64

		for _, s := range set {
			switch {
			case len(c.hits[s.gidx]) > 0:
				yes++
			case c.trunc:
				unknown++
			}
		}

		return q.decide(yes, unknown, int64(len(set)))
	}}
}
