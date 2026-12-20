package yara

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
)

// yexpr is a compiled term. needsHit means the term is false whenever none of
// the rule's strings matched, which lets the matcher skip rules with no hits.
type yexpr struct {
	fn       yfn
	typ      ytype
	needsHit bool

	// count is set for "#a": on a cut-off buffer its value is only a lower
	// bound, which still settles "#a >= n" as true.
	count func(*yctx) int64

	// sch and obj describe a module struct, array or dictionary term.
	sch *ysch
	obj func(*yctx) *yobj

	// mod and prefix say which module a struct, array or dictionary term belongs
	// to and the dotted path to it, so a loop variable can still name functions.
	mod    *ymodule
	prefix string

	re *yregex // a regular expression literal

	// isK marks an integer literal, whose value is kv.
	isK bool
	kv  int64
}

func plain(f yfn, t ytype) yexpr { return yexpr{fn: f, typ: t} }

func constant(n int64) yexpr {
	v := vint(n)

	e := plain(func(*yctx) yval { return v }, tInt)
	e.isK, e.kv = true, n

	return e
}

// condition marks e as usable where a truth value is expected.
func (p *yparser) condition(e yexpr) yexpr {
	switch e.typ {
	case tInt, tStr, tFloat:
		return e
	}

	p.unsupported("type")

	return e
}

// expr parses a condition. Unknown values follow YARA's three-valued logic: a
// false operand settles "and", a true one settles "or", and anything else that
// touches an unknown stays unknown. Undefined counts as false, as in YARA.
func (p *yparser) expr() yexpr {
	l := p.and()

	for p.isIdent("or") {
		p.lx.next()
		p.grow()

		prev, r := p.condition(l), p.condition(p.and())

		l = yexpr{typ: tInt, needsHit: prev.needsHit && r.needsHit, fn: func(c *yctx) yval {
			a, ak := truth(prev.fn(c), prev.typ)
			if ak && a {
				return vint(1)
			}

			b, bk := truth(r.fn(c), r.typ)
			if bk && b {
				return vint(1)
			}

			if !ak || !bk {
				return vunk
			}

			return vint(0)
		}}
	}

	return l
}

func (p *yparser) and() yexpr {
	l := p.not()

	for p.isIdent("and") {
		p.lx.next()
		p.grow()

		prev, r := p.condition(l), p.condition(p.not())

		l = yexpr{typ: tInt, needsHit: prev.needsHit || r.needsHit, fn: func(c *yctx) yval {
			a, ak := truth(prev.fn(c), prev.typ)
			if ak && !a {
				return vint(0)
			}

			b, bk := truth(r.fn(c), r.typ)
			if bk && !b {
				return vint(0)
			}

			if !ak || !bk {
				return vunk
			}

			return vint(1)
		}}
	}

	return l
}

func (p *yparser) not() yexpr {
	switch {
	case p.isIdent("not"):
		p.lx.next()
		p.grow()
		p.enter()

		e := p.condition(p.not())

		p.leave()

		return plain(func(c *yctx) yval {
			v := e.fn(c)
			if v.st != yOK {
				return v
			}

			t, _ := truth(v, e.typ)

			return vbool(!t)
		}, tInt)

	case p.isIdent("defined"):
		p.lx.next()
		p.grow()
		p.enter()

		e := p.condition(p.not())

		p.leave()

		return plain(func(c *yctx) yval {
			v := e.fn(c)
			if v.st == yUnk {
				return v
			}

			return vbool(v.st == yOK)
		}, tInt)
	}

	return p.eq()
}

// ybin is one binary operator, with the form it takes for each operand type.
type ybin struct {
	i func(a, b int64) yval
	f func(a, b float64) yval
	s func(a, b string) yval

	// cmp marks an operator whose result is a truth value even for floats.
	cmp bool
}

const floatEpsilon = 2.220446049250313e-16

var eqOps = map[string]ybin{
	"==": {cmp: true,
		i: func(a, b int64) yval { return vbool(a == b) },
		f: func(a, b float64) yval { return vbool(math.Abs(a-b) < floatEpsilon) },
		s: func(a, b string) yval { return vbool(a == b) }},
	"!=": {cmp: true,
		i: func(a, b int64) yval { return vbool(a != b) },
		f: func(a, b float64) yval { return vbool(!(math.Abs(a-b) < floatEpsilon)) },
		s: func(a, b string) yval { return vbool(a != b) }},
}

var relOps = map[string]ybin{
	"<": {cmp: true,
		i: func(a, b int64) yval { return vbool(a < b) },
		f: func(a, b float64) yval { return vbool(a < b) },
		s: func(a, b string) yval { return vbool(a < b) }},
	"<=": {cmp: true,
		i: func(a, b int64) yval { return vbool(a <= b) },
		f: func(a, b float64) yval { return vbool(a <= b) },
		s: func(a, b string) yval { return vbool(a <= b) }},
	">": {cmp: true,
		i: func(a, b int64) yval { return vbool(a > b) },
		f: func(a, b float64) yval { return vbool(a > b) },
		s: func(a, b string) yval { return vbool(a > b) }},
	">=": {cmp: true,
		i: func(a, b int64) yval { return vbool(a >= b) },
		f: func(a, b float64) yval { return vbool(a >= b) },
		s: func(a, b string) yval { return vbool(a >= b) }},
}

var (
	orOps  = map[string]ybin{"|": {i: func(a, b int64) yval { return vint(a | b) }}}
	xorOps = map[string]ybin{"^": {i: func(a, b int64) yval { return vint(a ^ b) }}}
	andOps = map[string]ybin{"&": {i: func(a, b int64) yval { return vint(a & b) }}}

	shiftOps = map[string]ybin{
		"<<": {i: func(a, b int64) yval { return shift(a, b, true) }},
		">>": {i: func(a, b int64) yval { return shift(a, b, false) }},
	}

	addOps = map[string]ybin{
		"+": {i: func(a, b int64) yval { return vint(a + b) }, f: func(a, b float64) yval { return vflt(a + b) }},
		"-": {i: func(a, b int64) yval { return vint(a - b) }, f: func(a, b float64) yval { return vflt(a - b) }},
	}

	mulOps = map[string]ybin{
		"*":  {i: func(a, b int64) yval { return vint(a * b) }, f: func(a, b float64) yval { return vflt(a * b) }},
		"\\": {i: func(a, b int64) yval { return safeDiv(a, b, false) }, f: func(a, b float64) yval { return vflt(a / b) }},
		"%":  {i: func(a, b int64) yval { return safeDiv(a, b, true) }},
	}
)

func shift(a, b int64, left bool) yval {
	switch {
	case b < 0:
		return vundef
	case b > 63:
		return vint(0)
	case left:
		return vint(a << uint(b))
	}

	return vint(a >> uint(b))
}

// safeDiv is undefined for a zero divisor and for the one overflowing case,
// as in YARA.
func safeDiv(a, b int64, mod bool) yval {
	if b == 0 || a == math.MinInt64 && b == -1 {
		return vundef
	}

	if mod {
		return vint(a % b)
	}

	return vint(a / b)
}

func isNum(t ytype) bool { return t == tInt || t == tFloat }

func asFloat(v yval, t ytype) float64 {
	if t == tFloat {
		return v.f
	}

	return float64(v.i)
}

// binary combines two terms with op after checking their types.
func (p *yparser) binary(name string, op ybin, l, r yexpr) yexpr {
	switch {
	case l.typ == tInt && r.typ == tInt && op.i != nil:
		atLeast := l.count != nil && (name == ">" || name == ">=")

		return plain(func(c *yctx) yval {
			a, b := l.fn(c), r.fn(c)

			if a.st == yUnk && atLeast && b.st == yOK {
				// Cut off: the real count is at least what was seen.
				if v := op.i(l.count(c), b.i); v.i != 0 {
					return vint(1)
				}
			}

			if h, bad := hole(a, b); bad {
				return h
			}

			return op.i(a.i, b.i)
		}, tInt)

	case isNum(l.typ) && isNum(r.typ) && op.f != nil:
		typ := tFloat
		if op.cmp {
			typ = tInt
		}

		lt, rt := l.typ, r.typ

		return plain(func(c *yctx) yval {
			a, b := l.fn(c), r.fn(c)
			if h, bad := hole(a, b); bad {
				return h
			}

			return op.f(asFloat(a, lt), asFloat(b, rt))
		}, typ)

	case l.typ == tStr && r.typ == tStr && op.s != nil:
		return plain(func(c *yctx) yval {
			a, b := l.fn(c), r.fn(c)
			if h, bad := hole(a, b); bad {
				return h
			}

			return op.s(a.s, b.s)
		}, tInt)
	}

	p.unsupported("type")

	return yexpr{}
}

// level parses a left-associative run of binary operators.
func (p *yparser) level(next func() yexpr, ops map[string]ybin) yexpr {
	l := next()

	for {
		t := p.lx.peek()

		op, ok := ops[t.text]
		if t.kind != ytPunct || !ok {
			return l
		}

		// "50% of them" is a quantifier, not a remainder.
		if t.text == "%" {
			if n := p.lx.peek2(); n.kind == ytIdent && n.text == "of" {
				return l
			}
		}

		p.lx.next()
		p.grow()

		l = p.binary(t.text, op, l, next())
	}
}

var strOps = map[string]func(a, b string) bool{
	"contains":    strings.Contains,
	"icontains":   func(a, b string) bool { return strings.Contains(asciiLower(a), asciiLower(b)) },
	"startswith":  strings.HasPrefix,
	"istartswith": func(a, b string) bool { return strings.HasPrefix(asciiLower(a), asciiLower(b)) },
	"endswith":    strings.HasSuffix,
	"iendswith":   func(a, b string) bool { return strings.HasSuffix(asciiLower(a), asciiLower(b)) },
	"iequals":     func(a, b string) bool { return asciiLower(a) == asciiLower(b) },
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 32
				}
			}

			return string(b)
		}
	}

	return s
}

// eq parses "==", "!=" and the string operators, which bind looser than "<".
func (p *yparser) eq() yexpr {
	l := p.rel()

	for {
		t := p.lx.peek()

		switch {
		case t.kind == ytPunct && (t.text == "==" || t.text == "!="):
			p.lx.next()
			p.grow()

			l = p.binary(t.text, eqOps[t.text], l, p.rel())

		case t.kind == ytIdent && t.text == "matches":
			p.lx.next()
			p.grow()

			l = p.matches(l, p.rel())

		case t.kind == ytIdent && strOps[t.text] != nil:
			p.lx.next()
			p.grow()

			l = p.stringOp(strOps[t.text], l, p.rel())

		default:
			return l
		}
	}
}

func (p *yparser) stringOp(op func(a, b string) bool, l, r yexpr) yexpr {
	if l.typ != tStr || r.typ != tStr {
		p.unsupported("type")
	}

	return plain(func(c *yctx) yval {
		a, b := l.fn(c), r.fn(c)
		if h, bad := hole(a, b); bad {
			return h
		}

		return vbool(op(a.s, b.s))
	}, tInt)
}

func (p *yparser) matches(l, r yexpr) yexpr {
	if l.typ != tStr || r.typ != tRegex || r.re == nil {
		p.unsupported("type")
	}

	rx := r.re

	return plain(func(c *yctx) yval {
		a := l.fn(c)
		if a.st != yOK {
			return a
		}

		return vbool(rx.matchString(a.s))
	}, tInt)
}

// rel parses "<", "<=", ">" and ">=". An integer, or any integer expression,
// followed by "of" or "%" and "of" is a quantifier.
func (p *yparser) rel() yexpr {
	l := p.level(p.bitOr, relOps)

	if p.isIdent("of") {
		return p.ofFrom(p.quantOf(l, false))
	}

	if p.isPunct("%") {
		if n := p.lx.peek2(); n.kind == ytIdent && n.text == "of" {
			p.lx.next()

			return p.ofFrom(p.quantOf(l, true))
		}
	}

	return l
}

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

		switch e.typ {
		case tInt:
			return plain(func(c *yctx) yval {
				v := e.fn(c)
				if v.st == yOK {
					v.i = -v.i
				}

				return v
			}, tInt)

		case tFloat:
			return plain(func(c *yctx) yval {
				v := e.fn(c)
				if v.st == yOK {
					v.f = -v.f
				}

				return v
			}, tFloat)
		}

		p.unsupported("type")

	case p.isPunct("~"):
		p.lx.next()
		p.grow()
		p.enter()

		e := p.unary()

		p.leave()

		if e.typ != tInt {
			p.unsupported("type")
		}

		return plain(func(c *yctx) yval {
			v := e.fn(c)
			if v.st == yOK {
				v.i = ^v.i
			}

			return v
		}, tInt)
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

// readInt reads one integer of the given width from b, which holds exactly its bytes.
func readInt(b []byte, width int, signed, bigE bool) int64 {
	var v uint64

	for i := 0; i < width; i++ {
		if bigE {
			v = v<<8 | uint64(b[i])
		} else {
			v |= uint64(b[i]) << (8 * i)
		}
	}

	if signed {
		bits := uint(width * 8)
		return int64(v<<(64-bits)) >> (64 - bits)
	}

	return int64(v)
}

func (p *yparser) primary() yexpr {
	// Every nested form (a call argument, an index, a range bound) comes back
	// through here, so this one guard bounds the recursion of them all.
	p.grow()
	p.enter()

	defer p.leave()

	t := p.lx.next()

	switch t.kind {
	case ytNum:
		return constant(t.num)

	case ytFloat:
		v := vflt(t.f)

		return plain(func(*yctx) yval { return v }, tFloat)

	case ytStr:
		b, err := unescapeText(t.text)
		if err != nil {
			p.fail("bad string in condition: %v", err)
		}

		v := vstr(string(b))

		return plain(func(*yctx) yval { return v }, tStr)

	case ytStrID:
		return p.stringTest(t)

	case ytCount:
		return p.countOf(t)

	case ytOffset:
		return p.hitField(t, false)

	case ytLength:
		return p.hitField(t, true)

	case ytPunct:
		switch t.text {
		case "(":
			e := p.expr()

			p.expect(")")

			return e

		case "/":
			return p.regexLiteral(t)
		}

	case ytIdent:
		return p.word(t)
	}

	p.fail("unexpected %q in condition", t.text)

	return yexpr{}
}

// regexLiteral reads a /regular expression/ whose opening slash was just taken.
func (p *yparser) regexLiteral(slash ytok) yexpr {
	p.lx.peeked = nil
	p.lx.pos = slash.pos

	_, body, flags, err := p.lx.rawValue()
	if err != nil {
		p.fail("%v", err)
	}

	rx, err := compileYRegex(body, strings.Contains(flags, "i"), strings.Contains(flags, "s"))
	if err != nil {
		p.unsupported("regex")
	}

	return yexpr{typ: tRegex, re: rx, fn: func(*yctx) yval { return vregex(rx) }}
}

// externals are the variables a scan front end hands to the rules.
var externals = map[string]bool{"filename": true, "filepath": true, "extension": true}

// unsupportedExternals are variables this engine cannot supply.
var unsupportedExternals = map[string]bool{"filetype": true, "md5": true, "owner": true}

func external(name string) yexpr {
	return plain(func(c *yctx) yval {
		if c.path == "" {
			return vundef
		}

		switch name {
		case "filename":
			return vstr(filepath.Base(c.path))
		case "extension":
			return vstr(strings.ToLower(filepath.Ext(c.path)))
		}

		return vstr(c.path)
	}, tStr)
}

func (p *yparser) word(t ytok) yexpr {
	switch t.text {
	case "filesize":
		return plain(func(c *yctx) yval {
			if c.size < 0 {
				return vunk
			}

			return vint(c.size)
		}, tInt)
	case "true":
		return constant(1)
	case "false":
		return constant(0)
	case "for":
		return p.forLoop()
	case "entrypoint":
		p.unsupported(t.text)
	}

	if q, ok := quantWords[t.text]; ok {
		return p.ofFrom(q)
	}

	if i := slices.IndexFunc(p.loops, func(v yloopVar) bool { return v.name == t.text }); i >= 0 {
		return p.loopRef(p.loops[i])
	}

	if r, ok := intReaders[t.text]; ok {
		p.expect("(")

		off := p.expr()
		if off.typ != tInt {
			p.unsupported("type")
		}

		p.expect(")")

		return plain(func(c *yctx) yval {
			o := off.fn(c)
			if o.st != yOK {
				return o
			}

			var buf [4]byte

			b := buf[:r.width]

			if !c.readAt(b, o.i) {
				if o.i < 0 || c.size >= 0 && o.i > c.size-int64(r.width) {
					return vundef
				}

				return vunk
			}

			return vint(readInt(b, r.width, r.signed, r.bigE))
		}, tInt)
	}

	if externals[t.text] {
		return external(t.text)
	}

	if unsupportedExternals[t.text] {
		p.unsupported("external")
	}

	if r := p.s.byName[t.text]; r != nil {
		idx := r.idx

		return plain(func(c *yctx) yval { return c.ruleVal(idx) }, tInt)
	}

	if p.s.skippedNames[t.text] {
		p.unsupported("dependency")
	}

	if p.file.bad[t.text] {
		p.unsupported("module " + t.text)
	}

	if m := ymodules[t.text]; m != nil && p.file.imports[t.text] {
		return p.moduleRef(m)
	}

	if p.isPunct(".") || p.isPunct("[") || p.isPunct("(") {
		p.unsupported("module")
	}

	p.fail("undefined identifier %q", t.text)

	return yexpr{}
}
