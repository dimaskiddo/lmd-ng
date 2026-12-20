package yara

import (
	"cmp"
	"slices"
	"sort"
)

// ystrRef names a string in a condition: a fixed one, or (slot >= 0) the string
// the enclosing "for ... of" loop is looking at.
type ystrRef struct {
	str  *yString
	slot int
}

func (r ystrRef) of(c *yctx) *yString {
	if r.slot >= 0 {
		return c.loop[r.slot].str
	}

	return r.str
}

// need makes the matcher keep every offset of the string, not just the first.
func (r ystrRef) need() {
	if r.str != nil {
		r.str.needOff = true
	}
}

func (p *yparser) lookup(id string) *yString {
	str := p.strs[id]
	if str == nil {
		p.fail("undefined string %s", id)
	}

	return str
}

// strRef resolves "$a", "#a", "@a" or "!a"; the bare forms stand for the
// current string of a "for ... of" loop.
func (p *yparser) strRef(text string) ystrRef {
	if len(text) == 1 {
		if len(p.anon) == 0 {
			p.fail("%q is only valid inside a \"for ... of\" loop", text)
		}

		return ystrRef{slot: p.anon[len(p.anon)-1]}
	}

	return ystrRef{str: p.lookup("$" + text[1:]), slot: -1}
}

// rangeBounds parses "(lo .. hi)".
func (p *yparser) rangeBounds() (lo, hi yexpr) {
	p.expect("(")

	lo = p.bitOr()
	p.expect("..")

	hi = p.bitOr()
	p.expect(")")

	if lo.typ != tInt || hi.typ != tInt {
		p.unsupported("type")
	}

	return lo, hi
}

// firstFrom is the index of the first hit of s starting at or after off. The
// hits are sorted by offset once all strings have been searched.
func (c *yctx) firstFrom(s *yString, off int64) int {
	hs := c.hits[s.gidx]
	i, _ := slices.BinarySearchFunc(hs, off, func(h yhit, t int64) int { return cmp.Compare(int64(h.off), t) })

	return i
}

// countIn is how many hits of s start inside [lo, hi].
func (c *yctx) countIn(s *yString, lo, hi int64) int64 {
	hs := c.hits[s.gidx]
	i := c.firstFrom(s, lo)
	j := i + sort.Search(len(hs)-i, func(k int) bool { return int64(hs[i+k].off) > hi })

	return int64(j - i)
}

// hitIn says whether a hit of s starts inside [lo, hi]: yes, no, or unknown when
// matches that were never searched for could still sit there.
func (c *yctx) hitIn(s *yString, lo, hi int64) yval {
	if c.countIn(s, lo, hi) > 0 {
		return vint(1)
	}

	if c.exact(s) {
		return vint(0)
	}

	return vunk
}

// stringTest handles "$a", "$a at e" and "$a in (lo..hi)".
func (p *yparser) stringTest(t ytok) yexpr {
	ref := p.strRef(t.text)

	switch {
	case p.isIdent("at"):
		p.lx.next()
		ref.need()

		at := p.bitOr()
		if at.typ != tInt {
			p.unsupported("type")
		}

		return yexpr{typ: tInt, needsHit: true, fn: func(c *yctx) yval {
			want := at.fn(c)
			if want.st != yOK {
				return want
			}

			s := ref.of(c)
			if s == nil {
				return vundef
			}

			return c.hitIn(s, want.i, want.i)
		}}

	case p.isIdent("in"):
		p.lx.next()
		ref.need()

		lo, hi := p.rangeBounds()

		return yexpr{typ: tInt, needsHit: true, fn: func(c *yctx) yval {
			l, h := lo.fn(c), hi.fn(c)
			if x, bad := hole(l, h); bad {
				return x
			}

			s := ref.of(c)
			if s == nil {
				return vundef
			}

			return c.hitIn(s, l.i, h.i)
		}}
	}

	return yexpr{typ: tInt, needsHit: true, fn: func(c *yctx) yval {
		s := ref.of(c)
		if s == nil {
			return vundef
		}

		if len(c.hits[s.gidx]) > 0 {
			return vint(1)
		}

		if c.trunc {
			return vunk
		}

		return vint(0)
	}}
}

// countOf handles "#a" and "#a in (lo..hi)".
func (p *yparser) countOf(t ytok) yexpr {
	ref := p.strRef(t.text)
	ref.need()

	if p.isIdent("in") {
		p.lx.next()

		lo, hi := p.rangeBounds()

		return plain(func(c *yctx) yval {
			l, h := lo.fn(c), hi.fn(c)
			if x, bad := hole(l, h); bad {
				return x
			}

			s := ref.of(c)
			if s == nil {
				return vundef
			}

			if !c.exact(s) {
				return vunk
			}

			return vint(c.countIn(s, l.i, h.i))
		}, tInt)
	}

	count := func(c *yctx) int64 {
		if s := ref.of(c); s != nil {
			return int64(len(c.hits[s.gidx]))
		}

		return 0
	}

	return yexpr{typ: tInt, count: count, fn: func(c *yctx) yval {
		s := ref.of(c)
		if s == nil {
			return vundef
		}

		if !c.exact(s) {
			return vunk
		}

		return vint(count(c))
	}}
}

// hitField handles "@a", "@a[n]" (offset of the nth match, from 1) and the
// same for "!a" (length of the match).
func (p *yparser) hitField(t ytok, length bool) yexpr {
	ref := p.strRef(t.text)
	ref.need()

	nth := constant(1)

	if p.isPunct("[") {
		p.lx.next()

		nth = p.expr()
		if nth.typ != tInt {
			p.unsupported("type")
		}

		p.expect("]")
	}

	return plain(func(c *yctx) yval {
		n := nth.fn(c)
		if n.st != yOK {
			return n
		}

		s := ref.of(c)
		if s == nil {
			return vundef
		}

		hs := c.hits[s.gidx]

		// Once the cap is hit, a later pass may have dropped an earlier match.
		if len(hs) >= maxYARAOffsets && !s.ordered() {
			return vunk
		}

		if n.i >= 1 && n.i <= int64(len(hs)) {
			if length {
				return vint(int64(hs[n.i-1].ln))
			}

			return vint(int64(hs[n.i-1].off))
		}

		if c.exact(s) {
			return vundef
		}

		return vunk
	}, tInt)
}
