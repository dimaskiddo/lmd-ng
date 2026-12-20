package yara

import (
	"math"
	"slices"
	"strings"
)

type yquantKind int

const (
	qAll yquantKind = iota
	qCount
	qNone
)

// yquant is how many of a set must hold: all, none, at least n, or (pct) at
// least n percent. dyn is an n that is only known when the rule runs.
type yquant struct {
	kind yquantKind
	n    int64
	dyn  *yexpr
	pct  bool
}

var quantWords = map[string]yquant{
	"all":  {kind: qAll},
	"any":  {kind: qCount, n: 1},
	"none": {kind: qNone},
}

// quantOf turns an integer expression into a quantifier.
func (p *yparser) quantOf(e yexpr, pct bool) yquant {
	if e.typ != tInt {
		p.unsupported("type")
	}

	if !e.isK {
		return yquant{kind: qCount, dyn: &e, pct: pct}
	}

	switch {
	case pct && (e.kv < 1 || e.kv > 100):
		p.fail("a percentage must be between 1 and 100")
	case e.kv < 0:
		p.fail("a quantifier cannot be negative")
	case e.kv == 0 && !pct:
		return yquant{kind: qNone}
	}

	return yquant{kind: qCount, n: e.kv, pct: pct}
}

// needsHit reports whether the quantifier is false when every member is false.
func (q yquant) needsHit() bool {
	return q.kind == qAll || q.kind == qCount && q.dyn == nil && q.n >= 1
}

// decide settles the quantifier from how many of total members were true and
// how many are unknown. Like YARA, an empty set is never true.
func (q yquant) decide(c *yctx, yes, unknown, total int64) yval {
	if total == 0 {
		return vint(0)
	}

	kind, n := q.kind, q.n

	if q.dyn != nil {
		v := q.dyn.fn(c)

		switch {
		case v.st == yUnk:
			return vunk
		case v.st == yUndef || v.i < 0:
			return vint(0)
		}

		n = v.i

		if q.pct && (n < 1 || n > 100) {
			return vint(0)
		}

		if n == 0 && !q.pct {
			kind = qNone
		}
	}

	atLeast := func(k int64) yval {
		switch {
		case yes >= k:
			return vint(1)
		case yes+unknown >= k:
			return vunk
		}

		return vint(0)
	}

	switch kind {
	case qAll:
		return atLeast(total)

	case qNone:
		switch {
		case yes > 0:
			return vint(0)
		case unknown > 0:
			return vunk
		}

		return vint(1)
	}

	if q.pct {
		return atLeast((n*total + 99) / 100)
	}

	return atLeast(n)
}

// run evaluates body once per item (item sets the loop variables) and stops as
// soon as the answer is settled. A rule that spends maxLoopSteps is unknown.
func (q yquant) run(c *yctx, body yexpr, n int64, item func(c *yctx, i int64)) yval {
	var yes, unknown int64

	early := q.dyn == nil && !q.pct

	for i := int64(0); i < n; i++ {
		if c.steps++; c.steps > maxLoopSteps {
			return vunk
		}

		if c.steps&0xFFF == 0 && c.ctx != nil && c.ctx.Err() != nil {
			return vunk
		}

		item(c, i)

		t, known := truth(body.fn(c), body.typ)

		switch {
		case !known:
			unknown++
		case t:
			yes++
		}

		if !early {
			continue
		}

		switch no := i + 1 - yes - unknown; {
		case q.kind == qNone && yes > 0, q.kind == qAll && no > 0:
			return vint(0)
		case q.kind == qCount && yes >= q.n:
			return vint(1)
		}
	}

	return q.decide(c, yes, unknown, n)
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

// stringItems parses the inside of a string set after its "(".
func (p *yparser) stringItems() []*yString {
	var set []*yString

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

	return set
}

// stringSet parses "them" or "( $a, $b* )".
func (p *yparser) stringSet() []*yString {
	var set []*yString

	switch t := p.lx.next(); {
	case t.kind == ytIdent && t.text == "them":
		set = p.list

	case t.kind == ytPunct && t.text == "(":
		set = p.stringItems()

	default:
		p.fail("expected \"them\" or a list after \"of\"")
	}

	if len(set) == 0 {
		p.fail("empty string set")
	}

	return set
}

// ofFrom parses what follows a quantifier: "of", then a set of strings, with an
// optional "at" or "in", or a set of rules.
func (p *yparser) ofFrom(q yquant) yexpr {
	if t := p.lx.next(); t.kind != ytIdent || t.text != "of" {
		p.fail("expected \"of\"")
	}

	p.grow()

	if p.isPunct("(") && p.lx.peek2().kind == ytIdent {
		p.lx.next()

		return p.ruleSet(q)
	}

	set := p.stringSet()

	// span is the window of offsets a match must start in; nil means anywhere.
	// A window that is undefined or unknown settles the whole test.
	var span func(c *yctx) (lo, hi int64, v yval)

	switch {
	case p.isIdent("at"):
		p.lx.next()

		for _, s := range set {
			s.needOff = true
		}

		at := p.bitOr()
		if at.typ != tInt {
			p.unsupported("type")
		}

		span = func(c *yctx) (int64, int64, yval) {
			w := at.fn(c)

			return w.i, w.i, w
		}

	case p.isIdent("in"):
		p.lx.next()

		for _, s := range set {
			s.needOff = true
		}

		lo, hi := p.rangeBounds()

		span = func(c *yctx) (int64, int64, yval) {
			l, h := lo.fn(c), hi.fn(c)
			if x, bad := hole(l, h); bad {
				return 0, 0, x
			}

			return l.i, h.i, vint(1)
		}
	}

	return yexpr{typ: tInt, needsHit: q.needsHit(), fn: func(c *yctx) yval {
		var lo, hi int64

		if span != nil {
			var v yval

			if lo, hi, v = span(c); v.st != yOK {
				return v
			}
		}

		var yes, unknown int64

		for _, s := range set {
			var v yval

			switch {
			case span != nil:
				v = c.hitIn(s, lo, hi)
			case len(c.hits[s.gidx]) > 0:
				v = vint(1)
			case c.trunc:
				v = vunk
			default:
				v = vint(0)
			}

			switch {
			case v.st == yUnk:
				unknown++
			case v.i != 0:
				yes++
			}
		}

		return q.decide(c, yes, unknown, int64(len(set)))
	}}
}

// ruleSet parses "( rule1, prefix* )" after "of"; only rules defined earlier count.
func (p *yparser) ruleSet(q yquant) yexpr {
	var set []int

	for {
		id := p.lx.next()
		if id.kind != ytIdent {
			p.fail("rule name expected")
		}

		if p.isPunct("*") {
			p.lx.next()

			// A skipped rule that matches the prefix would be missing from the set.
			for name := range p.s.skippedNames {
				if strings.HasPrefix(name, id.text) {
					p.unsupported("dependency")
				}
			}

			for _, r := range p.s.rules {
				if strings.HasPrefix(r.name, id.text) {
					set = append(set, r.idx)
				}
			}
		} else {
			switch r := p.s.byName[id.text]; {
			case r != nil:
				set = append(set, r.idx)
			case p.s.skippedNames[id.text]:
				p.unsupported("dependency")
			default:
				p.fail("undefined rule %q", id.text)
			}
		}

		if p.isPunct(",") {
			p.lx.next()
			continue
		}

		p.expect(")")

		break
	}

	if len(set) == 0 {
		p.fail("empty rule set")
	}

	return plain(func(c *yctx) yval {
		var yes, unknown int64

		for _, ri := range set {
			switch v := c.ruleVal(ri); {
			case v.st == yUnk:
				unknown++
			case v.i != 0:
				yes++
			}
		}

		return q.decide(c, yes, unknown, int64(len(set)))
	}, tInt)
}

// yloopVar is a "for" variable in scope: its slot in yctx.loop and what it holds.
type yloopVar struct {
	name string
	slot int
	typ  ytype
	sch  *ysch

	// mod and prefix are those of the module term the variable was taken from.
	mod    *ymodule
	prefix string
}

// forLoop parses "for Q of set : ( body )" and "for Q v in iterable : ( body )".
func (p *yparser) forLoop() yexpr {
	p.grow()

	var q yquant

	if w, ok := quantWords[p.lx.peek().text]; ok && p.lx.peek().kind == ytIdent {
		p.lx.next()
		q = w
	} else {
		q = p.quantOf(p.bitOr(), false)
	}

	if p.nest++; p.nest > maxLoopNest {
		p.fail("loops nested too deeply")
	}

	defer func() { p.nest-- }()

	if p.isIdent("of") {
		return p.forOf(q)
	}

	var names []string

	for {
		v := p.lx.next()
		if v.kind != ytIdent {
			p.unsupported("for")
		}

		if slices.ContainsFunc(p.loops, func(l yloopVar) bool { return l.name == v.text }) || slices.Contains(names, v.text) {
			p.fail("duplicate loop variable %s", v.text)
		}

		names = append(names, v.text)

		if !p.isPunct(",") {
			break
		}

		p.lx.next()

		if len(names) == 2 {
			p.fail("too many loop variables")
		}
	}

	if !p.isIdent("in") {
		p.fail("expected \"in\" in a for loop")
	}

	p.lx.next()

	if p.isPunct("(") {
		if len(names) != 1 {
			p.fail("a list or range takes one loop variable")
		}

		return p.forList(q, names[0])
	}

	return p.forIterable(q, names)
}

// loopBody parses ": ( body )" with the given variables in scope.
func (p *yparser) loopBody(vars ...yloopVar) yexpr {
	p.expect(":")
	p.expect("(")

	mark := len(p.loops)
	p.loops = append(p.loops, vars...)

	p.enter()

	body := p.condition(p.expr())

	p.leave()

	p.loops = p.loops[:mark]
	p.expect(")")

	return body
}

// newSlots reserves n loop variable slots.
func (p *yparser) newSlots(n int) int {
	slot := p.slots
	if p.slots += n; p.slots > maxLoopVars {
		p.fail("loops nested too deeply")
	}

	return slot
}

func (p *yparser) forOf(q yquant) yexpr {
	p.lx.next()

	if len(p.anon) > 0 {
		p.fail("\"for ... of\" loops cannot be nested")
	}

	set := p.stringSet()

	for _, s := range set {
		s.needOff = true
	}

	slot := p.newSlots(1)
	p.anon = append(p.anon, slot)

	body := p.loopBody()

	p.anon = p.anon[:len(p.anon)-1]
	p.slots = slot

	return yexpr{typ: tInt, needsHit: body.needsHit && q.needsHit(), fn: func(c *yctx) yval {
		return q.run(c, body, int64(len(set)), func(c *yctx, i int64) { c.loop[slot] = yloop{str: set[i]} })
	}}
}

// forList handles "in (lo..hi)" and "in (a, b, ...)".
func (p *yparser) forList(q yquant, name string) yexpr {
	p.lx.next()

	first := p.bitOr()

	slot := p.newSlots(1)

	if p.isPunct("..") {
		p.lx.next()

		hi := p.bitOr()
		p.expect(")")

		if first.typ != tInt || hi.typ != tInt {
			p.unsupported("type")
		}

		body := p.loopBody(yloopVar{name: name, slot: slot, typ: tInt})
		p.slots = slot

		return yexpr{typ: tInt, needsHit: body.needsHit && q.needsHit(), fn: func(c *yctx) yval {
			lo := first.fn(c)
			if lo.st == yUnk {
				return vunk
			}

			h := hi.fn(c)

			// An undefined bound is an empty range, which is false.
			if lo.st == yUndef || h.st == yUndef {
				return vint(0)
			}

			item := func(c *yctx, i int64) { c.loop[slot] = yloop{v: vint(lo.i + i)} }

			if h.st == yOK {
				return q.run(c, body, rangeLen(lo.i, h.i), item)
			}

			// A cut-off "#a" is a lower bound, so a hit among the first matches
			// still settles "any" and "N" as true.
			if hi.count == nil || q.kind != qCount || q.dyn != nil || q.pct {
				return vunk
			}

			if v := q.run(c, body, rangeLen(lo.i, hi.count(c)), item); v.st == yOK && v.i != 0 {
				return vint(1)
			}

			return vunk
		}}
	}

	items := []yexpr{first}

	for p.isPunct(",") {
		p.lx.next()
		p.grow()

		items = append(items, p.bitOr())
	}

	p.expect(")")

	typ := first.typ
	if typ != tInt && typ != tStr {
		p.unsupported("type")
	}

	for _, it := range items {
		if it.typ != typ {
			p.unsupported("type")
		}
	}

	body := p.loopBody(yloopVar{name: name, slot: slot, typ: typ})
	p.slots = slot

	return yexpr{typ: tInt, needsHit: body.needsHit && q.needsHit(), fn: func(c *yctx) yval {
		return q.run(c, body, int64(len(items)), func(c *yctx, i int64) { c.loop[slot] = yloop{v: items[i].fn(c)} })
	}}
}

// forIterable handles "in pe.sections" (one variable) and "in pe.version_info"
// (key and value).
func (p *yparser) forIterable(q yquant, names []string) yexpr {
	it := p.primary()

	switch {
	case it.typ == tArr && len(names) == 1:
		slot := p.newSlots(1)
		elem := it.sch.elem

		body := p.loopBody(yloopVar{name: names[0], slot: slot, typ: elem.t, sch: elem, mod: it.mod, prefix: it.prefix + "[]."})
		p.slots = slot

		return yexpr{typ: tInt, fn: func(c *yctx) yval {
			o := it.obj(c)
			if o == unkObj {
				return vunk
			}

			if o == nil {
				return vint(0)
			}

			return q.run(c, body, int64(len(o.arr)), func(c *yctx, i int64) {
				e := o.arr[i]
				c.loop[slot] = yloop{v: e.v, o: e}
			})
		}}

	case it.typ == tDict && len(names) == 2:
		slot := p.newSlots(2)
		elem := it.sch.elem

		body := p.loopBody(
			yloopVar{name: names[0], slot: slot, typ: tStr},
			yloopVar{name: names[1], slot: slot + 1, typ: elem.t, sch: elem, mod: it.mod, prefix: it.prefix + "[]."},
		)
		p.slots = slot

		return yexpr{typ: tInt, fn: func(c *yctx) yval {
			o := it.obj(c)
			if o == unkObj {
				return vunk
			}

			if o == nil {
				return vint(0)
			}

			return q.run(c, body, int64(len(o.keys)), func(c *yctx, i int64) {
				k := o.keys[i]
				e := o.kids[k]
				c.loop[slot] = yloop{v: vstr(k)}
				c.loop[slot+1] = yloop{v: e.v, o: e}
			})
		}}
	}

	p.unsupported("module")

	return yexpr{}
}
