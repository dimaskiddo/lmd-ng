package yara

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"slices"
	"sync"

	"github.com/dimaskiddo/lmd-ng/pkg/bytepattern"
)

// maxYARAVariants bounds the byte patterns one store holds. An xor string alone
// stands for up to 256 of them, so a hostile rule file could ask for gigabytes.
var maxYARAVariants = 1 << 19

// maxYARAOffsets bounds the match offsets kept for one string; a file full of
// one marker must not grow memory without limit. `#a` and `at` only
// see the first 1000 matches; raise it if a rule needs more.
const maxYARAOffsets = 1000

// maxLoopNest is libyara's default depth. maxLoopSteps bounds the loop bodies
// one rule may run on one file, so a huge range cannot stall a scan.
const (
	maxLoopNest  = 4
	maxLoopVars  = 8
	maxLoopSteps = 1 << 20
)

// Input is one file handed to the matcher. Head is the part of it the
// strings are searched in; File, when set, lets modules and integer reads reach
// the rest.
type Input struct {
	Head []byte
	Size int64 // the real size, or -1 when it could not be read
	File io.ReaderAt
	Path string
}

// ordered reports whether the hits of the string come out in file order: one
// pattern, one pass over the buffer.
func (s *yString) ordered() bool { return len(s.variants) <= 1 && s.rx == nil }

type yString struct {
	id       string
	gidx     int
	variants []*yVariant
	rx       *yregex
	reASCII  bool // a regex string is searched as ascii text, as wide text, or both
	reWide   bool
	fullword bool
	// needOff is set when the condition looks at offsets or counts; otherwise
	// the first match settles the string.
	needOff bool
}

// yVariant is one byte pattern of a string (its ascii or wide form, or a hex
// body). atomOff is where a 3-byte literal sits inside the first element; the
// literal is what the single pass over the buffer looks for.
type yVariant struct {
	id      int
	pat     *bytepattern.Pattern
	str     *yString
	fixed   int // length of a text match, 0 for hex
	wide    bool
	nocase  bool
	atomOff int
	atom    uint32
}

type yRule struct {
	name    string
	private bool
	global  bool
	ns      int // the rule file it came from; a global rule gates only its own
	idx     int
	cond    yfn
	// always is set when the rule can fire with none of its strings matched.
	always bool
}

// Store holds YARA rules and matches them against files. Rules the engine
// cannot run are skipped and counted in Skipped. Load first, then share: Match
// is safe for concurrent use once loading is done.
type Store struct {
	rules   []*yRule
	byName  map[string]*yRule
	nstr    int
	nvar    int
	nbytes  int // pattern bytes held, against maxPatternBytes
	pending []*yVariant
	owner   []int32 // rule index by string index
	always  []int
	exact   map[uint32][]*yVariant
	fold    map[uint32][]*yVariant
	pre     [1 << 18]uint64 // one bit per 3-byte atom, to skip most positions cheaply
	slow    []*yVariant
	regexes []*yString
	globals []int
	nns     int
	pool    sync.Pool

	// Skipped counts rules left out, by reason.
	Skipped map[string]int
	// skippedNames lets later rules that name a skipped rule be skipped too.
	skippedNames map[string]bool
}

// New creates an empty store.
func New() *Store {
	return &Store{
		byName:       map[string]*yRule{},
		exact:        map[uint32][]*yVariant{},
		fold:         map[uint32][]*yVariant{},
		Skipped:      map[string]int{},
		skippedNames: map[string]bool{},
	}
}

// TotalCount returns the number of loaded rules that can report, private ones excluded.
func (s *Store) TotalCount() int {
	n := 0

	for _, r := range s.rules {
		if !r.private {
			n++
		}
	}

	return n
}

// SkippedTotal returns how many rules were left out.
func (s *Store) SkippedTotal() int {
	n := 0
	for _, c := range s.Skipped {
		n += c
	}

	return n
}

// maxYARASource bounds one rules file; the real rule set is about 6 MiB.
const maxYARASource = 64 << 20

// Load parses rules from r. Rules it cannot handle are skipped, not errors.
func (s *Store) Load(r io.Reader, source string) error {
	src, err := readRules(r, source)
	if err != nil {
		return err
	}

	s.parseSource(src, source, nil)

	return nil
}

// parseSource parses src as one more file of rules, set up by setup when given,
// and indexes what it holds.
func (s *Store) parseSource(src, source string, setup func(*yfile)) {
	s.nns++

	f := newYFile(s.nns)
	if setup != nil {
		setup(f)
	}

	s.parse(src, source, f)
	s.finalize()
}

func (s *Store) skip(reason string) { s.Skipped[reason]++ }

// add registers a parsed rule and indexes the atoms of its strings.
func (s *Store) add(r *yRule, strs []*yString) {
	r.idx = len(s.rules)
	s.rules = append(s.rules, r)
	s.byName[r.name] = r

	if r.global {
		s.globals = append(s.globals, r.idx)
	} else if r.always {
		s.always = append(s.always, r.idx)
	}

	for _, str := range strs {
		for len(s.owner) <= str.gidx {
			s.owner = append(s.owner, -1)
		}

		s.owner[str.gidx] = int32(r.idx)

		if str.rx != nil {
			s.regexes = append(s.regexes, str)
		}

		for _, v := range str.variants {
			v.id = s.nvar
			s.nvar++
			s.pending = append(s.pending, v)
		}
	}
}

// maxAtomSearch is how far into a pattern an atom is looked for.
const maxAtomSearch = 64

// atomWindows lists the 3-byte literals a variant's first element offers.
func atomWindows(v *yVariant) (starts []int, keys []uint32) {
	e := v.pat.Elems[0]
	if len(e.Alts) != 1 {
		return nil, nil
	}

	alt := e.Alts[0]

	// An atom near the start is as good as any, and a huge string must not make
	// a window for every one of its bytes.
	for i := 0; i+3 <= min(len(alt), maxAtomSearch); i++ {
		if atomable(alt[i], v.nocase) && atomable(alt[i+1], v.nocase) && atomable(alt[i+2], v.nocase) {
			starts = append(starts, i)
			keys = append(keys, uint32(alt[i].Value)<<16|uint32(alt[i+1].Value)<<8|uint32(alt[i+2].Value))
		}
	}

	return starts, keys
}

// finalize gives every new variant the cheapest 3-byte literal of its first
// element as its atom: made of rare bytes and shared with few other variants,
// so a scan verifies as few false candidates as possible. A variant without
// one is searched linearly.
func (s *Store) finalize() {
	type window struct {
		starts []int
		keys   []uint32
	}

	wins := make([]window, len(s.pending))

	// How many variants share each 3-byte key: this batch's windows plus the
	// atoms earlier batches put in the tables. The tables fill only below, so
	// the seed is what earlier batches left.
	pop := map[uint32]int{}
	seen := map[uint32]bool{}

	for i, v := range s.pending {
		wins[i].starts, wins[i].keys = atomWindows(v)

		clear(seen)

		for _, k := range wins[i].keys {
			if !seen[k] {
				seen[k] = true

				if _, ok := pop[k]; !ok {
					pop[k] = len(s.exact[k]) + len(s.fold[k])
				}

				pop[k]++
			}
		}
	}

	for i, v := range s.pending {
		best, bestCost := -1, 1<<30
		alt := v.pat.Elems[0].Alts

		for w, at := range wins[i].starts {
			k := wins[i].keys[w]
			cost := bytepattern.ByteCost(byte(k>>16)) + bytepattern.ByteCost(byte(k>>8)) + bytepattern.ByteCost(byte(k)) + 6*pop[k]

			if cost < bestCost {
				best, bestCost = at, cost
			}
		}

		if best < 0 {
			s.slow = append(s.slow, v)
			continue
		}

		b := alt[0][best : best+3]
		v.atomOff = best
		v.atom = uint32(b[0].Value)<<16 | uint32(b[1].Value)<<8 | uint32(b[2].Value)

		table := s.exact
		if v.nocase {
			table = s.fold
		}

		table[v.atom] = append(table[v.atom], v)

		for _, x := range cases(b[0].Value, v.nocase) {
			for _, y := range cases(b[1].Value, v.nocase) {
				for _, z := range cases(b[2].Value, v.nocase) {
					k := x<<16 | y<<8 | z
					s.pre[k>>6] |= 1 << (k & 63)
				}
			}
		}
	}

	s.pending = s.pending[:0]
}

func atomable(mb bytepattern.MaskedByte, nocase bool) bool {
	return !mb.Not && (mb.Mask == 0xFF || nocase && mb.Mask == 0xDF)
}

// cases lists the bytes b can show up as: both cases of a letter when nocase.
func cases(b byte, nocase bool) []uint32 {
	if nocase && b >= 'A' && b <= 'Z' {
		return []uint32{uint32(b), uint32(b) + 32}
	}

	return []uint32{uint32(b)}
}

type yScratch struct {
	hits      [][]yhit
	touched   []int
	rules     []uint8 // per rule: rUnset, rFalse, rTrue or rUnknown
	lowerBuf  []byte
	l1buf     latin1  // storage for the Latin-1 text of the buffer
	streamBuf []byte  // storage for reading a file in chunks
	req       []uint8 // per variant: 0 unknown, 1 its required literals exist, 2 they do not
	reqSet    []int
	cand      []int

	// states holds one search state per multi-part variant for the whole buffer,
	// so its memo and work budget cover every candidate instead of restarting.
	states map[int]*bytepattern.State
}

// What a rule evaluated to on this file, for rules that name it.
const (
	rUnset uint8 = iota
	rFalse
	rTrue
	rUnknown
)

// yhit is one match of a string: where it starts and how long it is.
type yhit struct{ off, ln int }

// yloop is what a loop variable holds: a value, or the module object or string
// it stands for.
type yloop struct {
	v   yval
	o   *yobj
	str *yString
}

type yctx struct {
	ctx   context.Context
	lower []byte
	data  []byte
	size  int64
	trunc bool
	file  io.ReaderAt
	path  string
	short bool // a module read reached past the head with no file behind it
	l1    *latin1
	hists map[[2]int64]*yhist
	spare yhist // counts of a range that has no room in hists
	loop  [maxLoopVars]yloop
	steps int
	mods  map[string]*yobj
	memo  map[yrange]yval
	*yScratch
}

func (c *yctx) record(str *yString, off, ln int) {
	h := c.hits[str.gidx]
	if len(h) == 0 {
		c.touched = append(c.touched, str.gidx)
	}

	if len(h) < maxYARAOffsets {
		c.hits[str.gidx] = append(h, yhit{off, ln})
	}
}

// text is the buffer as Latin-1 text for the regular expressions, made once.
func (c *yctx) text() *latin1 {
	if c.l1 == nil {
		c.l1 = newLatin1(c.data, &c.l1buf)
	}

	return c.l1
}

// ruleVal is what a reference to rule idx reads. A rule that was not evaluated
// had no matching string, so it is false, unless the buffer was cut off: then
// a string may sit in the unread part and the rule is unknown.
func (c *yctx) ruleVal(idx int) yval {
	switch c.rules[idx] {
	case rTrue:
		return vbool(true)
	case rFalse:
		return vbool(false)
	case rUnknown:
		return vunk
	}

	if c.trunc {
		return vunk
	}

	return vbool(false)
}

// exact reports whether the hits of str are all of them: the file was read to
// its end and the match cap was not reached.
func (c *yctx) exact(str *yString) bool {
	return !c.trunc && len(c.hits[str.gidx]) < maxYARAOffsets
}

// settled reports whether more matches of str would change nothing: one is
// enough unless offsets or counts are used, and then only up to the cap.
func (c *yctx) settled(str *yString) bool {
	n := len(c.hits[str.gidx])

	return n >= maxYARAOffsets || n > 0 && !str.needOff
}

// Match returns the names of the rules that fire on content, in rule order.
// fileSize is the real file size; content shorter than it was cut off, and
// strings that did not match then count as unknown rather than absent.
func (s *Store) Match(ctx context.Context, content []byte, fileSize int64) []string {
	return s.MatchInput(ctx, Input{Head: content, Size: fileSize})
}

// MatchInput is Match for a file that modules and integer reads can read beyond
// its head.
func (s *Store) MatchInput(ctx context.Context, in Input) []string {
	if len(s.rules) == 0 {
		return nil
	}

	// A scratch made before a later Load no longer fits the store.
	sc, _ := s.pool.Get().(*yScratch)
	if sc == nil || len(sc.hits) != s.nstr || len(sc.rules) != len(s.rules) || len(sc.req) != s.nvar {
		sc = &yScratch{hits: make([][]yhit, s.nstr), rules: make([]uint8, len(s.rules)), req: make([]uint8, s.nvar)}
	}

	defer func() {
		for _, i := range sc.touched {
			sc.hits[i] = sc.hits[i][:0]
		}

		sc.touched = sc.touched[:0]

		for _, id := range sc.reqSet {
			sc.req[id] = 0
		}

		sc.reqSet = sc.reqSet[:0]
		clear(sc.states)
		clear(sc.rules)

		sc.l1buf.text = nil
		s.pool.Put(sc)
	}()

	// A size below zero means it could not be read: nothing about the file end is known.
	c := &yctx{
		ctx: ctx, data: in.Head, size: in.Size, trunc: in.Size < 0 || int64(len(in.Head)) < in.Size,
		file: in.File, path: in.Path, yScratch: sc,
	}

	if !s.scanAtoms(ctx, c) || !s.scanSlow(ctx, c) {
		return nil
	}

	// Only rules with a matching string, or that can fire without one, need
	// evaluating; the rest are false by construction.
	cand := append(sc.cand[:0], s.always...)
	for _, g := range sc.touched {
		cand = append(cand, int(s.owner[g]))
		if byOffset := func(a, b yhit) int { return cmp.Compare(a.off, b.off) }; !slices.IsSortedFunc(sc.hits[g], byOffset) {
			slices.SortFunc(sc.hits[g], byOffset)
		}
	}

	cand = append(cand, s.globals...)

	slices.Sort(cand)
	sc.cand = cand

	// Rules run in the order they were written, so a rule can name an earlier
	// one. A global rule that is not true silences every other rule of its
	// file, which is applied once all of them have run.
	type fired struct {
		name string
		ns   int
	}

	var (
		hits     []fired
		silenced map[int]bool
	)

	for i, ri := range cand {
		if i > 0 && ri == cand[i-1] {
			continue
		}

		if i&63 == 0 && ctx.Err() != nil {
			return nil
		}

		r := s.rules[ri]
		c.steps = 0

		v := r.cond(c)

		switch {
		case v.st == yOK && v.i != 0:
			c.rules[ri] = rTrue

			if !r.private {
				hits = append(hits, fired{r.name, r.ns})
			}

		case v.st == yUnk:
			c.rules[ri] = rUnknown
		default:
			c.rules[ri] = rFalse
		}

		if r.global && c.rules[ri] != rTrue {
			if silenced == nil {
				silenced = map[int]bool{}
			}

			silenced[r.ns] = true
		}
	}

	out := make([]string, 0, len(hits))

	for _, h := range hits {
		if !silenced[h.ns] {
			out = append(out, h.name)
		}
	}

	return out
}

func (s *Store) scanAtoms(ctx context.Context, c *yctx) bool {
	data := c.data
	hasFold := len(s.fold) > 0

	for i := 0; i+3 <= len(data); i++ {
		if i&0xFFFF == 0 && ctx.Err() != nil {
			return false
		}

		b0, b1, b2 := data[i], data[i+1], data[i+2]

		k := uint32(b0)<<16 | uint32(b1)<<8 | uint32(b2)
		if s.pre[k>>6]&(1<<(k&63)) == 0 {
			continue
		}

		if refs := s.exact[k]; refs != nil {
			s.verify(c, refs, i)
		}

		if hasFold {
			if refs := s.fold[uint32(upper(b0))<<16|uint32(upper(b1))<<8|uint32(upper(b2))]; refs != nil {
				s.verify(c, refs, i)
			}
		}
	}

	return true
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 32
	}

	return b
}

func (s *Store) verify(c *yctx, refs []*yVariant, at int) {
	for _, v := range refs {
		if c.settled(v.str) {
			continue
		}

		if start := at - v.atomOff; start >= 0 {
			if ln, ok := v.matchesAt(c, start); ok {
				c.record(v.str, start, ln)
			}
		}
	}
}

// matchesAt reports whether the variant matches at start, and how long the
// match is.
func (v *yVariant) matchesAt(c *yctx, start int) (int, bool) {
	if len(v.pat.Elems) == 1 {
		ends, n := v.pat.Elems[0].MatchLens(c.data, start)
		if n == 0 || !v.bounded(c, start) {
			return 0, false
		}

		return ends[0] - start, true
	}

	// A failed multi-part match allocates; the literals every match needs are
	// checked once per buffer so most candidates never get that far.
	if len(v.pat.Required) > 0 && !c.requiredOK(v) {
		return 0, false
	}

	st := c.states[v.id]
	if st == nil {
		fresh := v.pat.NewState(c.data)
		st = &fresh

		if c.states == nil {
			c.states = map[int]*bytepattern.State{}
		}

		c.states[v.id] = st
	}

	if !v.pat.MatchAt(st, 0, start) {
		return 0, false
	}

	return st.End() - start, true
}

// haystack returns the buffer, or a lower-cased copy made once per scan.
func (c *yctx) haystack(lower bool) []byte {
	if !lower {
		return c.data
	}

	if c.lower == nil {
		c.lower = append(c.lowerBuf[:0], c.data...)
		for i, b := range c.lower {
			if b >= 'A' && b <= 'Z' {
				c.lower[i] = b + 32
			}
		}

		c.lowerBuf = c.lower
	}

	return c.lower
}

func (c *yctx) requiredOK(v *yVariant) bool {
	if c.req[v.id] == 0 {
		c.req[v.id] = 1
		if !v.pat.HasRequired(c.data) {
			c.req[v.id] = 2
		}

		c.reqSet = append(c.reqSet, v.id)
	}

	return c.req[v.id] == 1
}

// bounded applies the fullword modifier to a text match.
func (v *yVariant) bounded(c *yctx, start int) bool {
	if !v.str.fullword {
		return true
	}

	end := start + v.fixed

	return !c.cutAt(end, v.wide) && wordBounded(c.data, start, end, v.wide)
}

// cutAt reports a match that ends where a head that is only part of the file
// ends. What follows it was not read, and fullword and the end edges of a
// regular expression depend on it, so the match is left out and the string
// stays unknown.
func (c *yctx) cutAt(end int, wide bool) bool {
	if !c.trunc {
		return false
	}

	if wide {
		return end+1 >= len(c.data)
	}

	return end >= len(c.data)
}

func wordBounded(data []byte, start, end int, wide bool) bool {
	if wide {
		return !(start >= 2 && data[start-1] == 0 && isAlnum(data[start-2])) &&
			!(end+1 < len(data) && data[end+1] == 0 && isAlnum(data[end]))
	}

	return !(start > 0 && isAlnum(data[start-1])) && !(end < len(data) && isAlnum(data[end]))
}

// scanSlow handles what the atom pass cannot: patterns with no 3-byte literal,
// and regular expressions.
func (s *Store) scanSlow(ctx context.Context, c *yctx) bool {
	for _, v := range s.slow {
		if ctx.Err() != nil {
			return false
		}

		if c.settled(v.str) || !v.pat.HasRequired(c.data) {
			continue
		}

		e := v.pat.Elems[0]

		for p := e.Find(c.data, 0, -1); p >= 0 && !c.settled(v.str); p = e.Find(c.data, p+1, -1) {
			if ln, ok := v.matchesAt(c, p); ok {
				c.record(v.str, p, ln)
			}
		}
	}

	for _, str := range s.regexes {
		if ctx.Err() != nil {
			return false
		}

		rx := str.rx
		ascii, wide := str.reASCII, str.reWide

		// A literal every match holds; wide text spells it with a zero after each byte.
		if len(rx.lit) > 0 {
			hay := c.haystack(rx.litFold)
			ascii = ascii && bytes.Contains(hay, rx.lit)
			wide = wide && bytes.Contains(hay, rx.litWide)
		}

		if ascii {
			if !str.needOff && !str.fullword && !(c.trunc && rx.anchored) {
				if rx.matches(c.text()) {
					c.record(str, 0, 0)
				}
			} else {
				for _, m := range rx.findAll(c.text(), maxYARAOffsets) {
					if c.cutAt(m[1], false) && (str.fullword || rx.anchored) {
						continue
					}

					if !str.fullword || wordBounded(c.data, m[0], m[1], false) {
						c.record(str, m[0], m[1]-m[0])
					}
				}
			}
		}

		if wide && !c.settled(str) {
			for _, m := range rx.findAllWide(c.data, maxYARAOffsets) {
				if str.fullword && c.cutAt(m[0]+m[1], true) {
					continue
				}

				if !str.fullword || wordBounded(c.data, m[0], m[0]+m[1], true) {
					c.record(str, m[0], m[1])
				}
			}
		}
	}

	return true
}
