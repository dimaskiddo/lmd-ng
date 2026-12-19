package clamav

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sync"
)

// maxYARAOffsets bounds the match offsets kept for one string; a file full of
// one marker must not grow memory without limit. `#a` and `at` only
// see the first 1000 matches; raise it if a rule needs more.
const maxYARAOffsets = 1000

// maxLoopNest is libyara's default depth. maxLoopSteps bounds the loop bodies
// one rule may run on one file, so a huge range cannot stall a scan.
const (
	maxLoopNest  = 4
	maxLoopSteps = 1 << 20
)

type yString struct {
	id       string
	gidx     int
	variants []*yVariant
	re       *regexp.Regexp
	lit      []byte // a literal every regex match contains, to skip the regex cheaply
	litFold  bool   // lit is lower-case and matches either case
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
	pat     *bytePattern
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
	idx     int
	cond    yfn
	// always is set when the rule can fire with none of its strings matched.
	always bool
}

// YARAStore holds YARA rules loaded from source and matches them against
// buffers. It supports the module-free subset real rule sets use; rules outside
// it are skipped and counted in Skipped. Load first, then share: Match is safe
// for concurrent use once loading is done.
type YARAStore struct {
	rules   []*yRule
	byName  map[string]*yRule
	nstr    int
	nvar    int
	pending []*yVariant
	pop     map[uint32]int // how many variants' windows share each 3-byte key
	owner   []int32        // rule index by string index
	always  []int
	exact   map[uint32][]*yVariant
	fold    map[uint32][]*yVariant
	pre     [1 << 18]uint64 // one bit per 3-byte atom, to skip most positions cheaply
	slow    []*yVariant
	regexes []*yString
	pool    sync.Pool

	// Skipped counts rules left out, by reason.
	Skipped map[string]int
	// skippedNames lets later rules that name a skipped rule be skipped too.
	skippedNames map[string]bool
}

// NewYARAStore creates an empty store.
func NewYARAStore() *YARAStore {
	return &YARAStore{
		byName:       map[string]*yRule{},
		exact:        map[uint32][]*yVariant{},
		fold:         map[uint32][]*yVariant{},
		pop:          map[uint32]int{},
		Skipped:      map[string]int{},
		skippedNames: map[string]bool{},
	}
}

// TotalCount returns the number of loaded rules that can report, private ones excluded.
func (s *YARAStore) TotalCount() int {
	n := 0

	for _, r := range s.rules {
		if !r.private {
			n++
		}
	}

	return n
}

// SkippedTotal returns how many rules were left out.
func (s *YARAStore) SkippedTotal() int {
	n := 0
	for _, c := range s.Skipped {
		n += c
	}

	return n
}

// maxYARASource bounds one rules file; the real rule set is about 6 MiB.
const maxYARASource = 64 << 20

// LoadYARA parses rules from r. Rules it cannot handle are skipped, not errors.
func (s *YARAStore) LoadYARA(r io.Reader, source string) error {
	src, err := io.ReadAll(io.LimitReader(r, maxYARASource+1))
	if err != nil {
		return err
	}

	if len(src) > maxYARASource {
		return fmt.Errorf("%s: YARA rules are larger than %d MiB", source, maxYARASource>>20)
	}

	s.parse(string(src), source)
	s.finalize()

	return nil
}

func (s *YARAStore) skip(reason string) { s.Skipped[reason]++ }

// add registers a parsed rule and indexes the atoms of its strings.
func (s *YARAStore) add(r *yRule, strs []*yString) {
	r.idx = len(s.rules)
	s.rules = append(s.rules, r)
	s.byName[r.name] = r

	if r.always {
		s.always = append(s.always, r.idx)
	}

	for _, str := range strs {
		for len(s.owner) <= str.gidx {
			s.owner = append(s.owner, -1)
		}

		s.owner[str.gidx] = int32(r.idx)

		if str.re != nil {
			s.regexes = append(s.regexes, str)
		}

		for _, v := range str.variants {
			v.id = s.nvar
			s.nvar++
			s.pending = append(s.pending, v)
		}
	}
}

// atomWindows lists the 3-byte literals a variant's first element offers.
func atomWindows(v *yVariant) (starts []int, keys []uint32) {
	e := v.pat.elems[0]
	if len(e.alts) != 1 {
		return nil, nil
	}

	alt := e.alts[0]

	for i := 0; i+3 <= len(alt); i++ {
		if atomable(alt[i], v.nocase) && atomable(alt[i+1], v.nocase) && atomable(alt[i+2], v.nocase) {
			starts = append(starts, i)
			keys = append(keys, uint32(alt[i].value)<<16|uint32(alt[i+1].value)<<8|uint32(alt[i+2].value))
		}
	}

	return starts, keys
}

// finalize gives every new variant the cheapest 3-byte literal of its first
// element as its atom: made of rare bytes and shared with few other variants,
// so a scan verifies as few false candidates as possible. A variant without
// one is searched linearly.
func (s *YARAStore) finalize() {
	type window struct {
		starts []int
		keys   []uint32
	}

	wins := make([]window, len(s.pending))

	for i, v := range s.pending {
		wins[i].starts, wins[i].keys = atomWindows(v)

		seen := map[uint32]bool{}

		for _, k := range wins[i].keys {
			if !seen[k] {
				seen[k] = true
				s.pop[k]++
			}
		}
	}

	for i, v := range s.pending {
		best, bestCost := -1, 1<<30
		alt := v.pat.elems[0].alts

		for w, at := range wins[i].starts {
			k := wins[i].keys[w]
			cost := byteCost(byte(k>>16)) + byteCost(byte(k>>8)) + byteCost(byte(k)) + 6*s.pop[k]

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
		v.atom = uint32(b[0].value)<<16 | uint32(b[1].value)<<8 | uint32(b[2].value)

		table := s.exact
		if v.nocase {
			table = s.fold
		}

		table[v.atom] = append(table[v.atom], v)

		for _, x := range cases(b[0].value, v.nocase) {
			for _, y := range cases(b[1].value, v.nocase) {
				for _, z := range cases(b[2].value, v.nocase) {
					k := x<<16 | y<<8 | z
					s.pre[k>>6] |= 1 << (k & 63)
				}
			}
		}
	}

	s.pending = s.pending[:0]
}

func atomable(mb maskedByte, nocase bool) bool {
	return mb.mask == 0xFF || nocase && mb.mask == 0xDF
}

// byteCost ranks how often a byte shows up in ordinary files; an atom made of
// rare bytes yields few false candidates.
func byteCost(b byte) int {
	switch {
	case b == 0x00:
		return 40
	case b == 0xFF:
		return 30
	case b == ' ' || b == '\n' || b == '\r' || b == '\t':
		return 12
	case b == 0x90 || b == 0xCC || b == 0x8B || b == 0x48 || b == 0x89:
		return 10
	case b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9':
		return 5
	case b < 0x80:
		return 3
	}

	return 2
}

// cases lists the bytes b can show up as: both cases of a letter when nocase.
func cases(b byte, nocase bool) []uint32 {
	if nocase && b >= 'A' && b <= 'Z' {
		return []uint32{uint32(b), uint32(b) + 32}
	}

	return []uint32{uint32(b)}
}

type yScratch struct {
	hits     [][]int
	touched  []int
	rules    []bool
	lowerBuf []byte
	req      []uint8 // per variant: 0 unknown, 1 its required literals exist, 2 they do not
	reqSet   []int
	cand     []int

	// states holds one search state per multi-part variant for the whole buffer,
	// so its memo and work budget cover every candidate instead of restarting.
	states map[int]*matchState
}

type yctx struct {
	lower []byte
	data  []byte
	size  int64
	trunc bool
	loop  [maxLoopNest]int64
	steps int
	*yScratch
}

func (c *yctx) record(str *yString, off int) {
	h := c.hits[str.gidx]
	if len(h) == 0 {
		c.touched = append(c.touched, str.gidx)
	}

	if len(h) < maxYARAOffsets {
		c.hits[str.gidx] = append(h, off)
	}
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
func (s *YARAStore) Match(ctx context.Context, content []byte, fileSize int64) []string {
	if len(s.rules) == 0 {
		return nil
	}

	sc, _ := s.pool.Get().(*yScratch)
	if sc == nil {
		sc = &yScratch{hits: make([][]int, s.nstr), rules: make([]bool, len(s.rules)), req: make([]uint8, s.nvar)}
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
		s.pool.Put(sc)
	}()

	// A size below zero means it could not be read: nothing about the file end is known.
	c := &yctx{data: content, size: fileSize, trunc: fileSize < 0 || int64(len(content)) < fileSize, yScratch: sc}

	if !s.scanAtoms(ctx, c) || !s.scanSlow(ctx, c) {
		return nil
	}

	// Only rules with a matching string, or that can fire without one, need
	// evaluating; the rest are false by construction.
	cand := append(sc.cand[:0], s.always...)
	for _, g := range sc.touched {
		cand = append(cand, int(s.owner[g]))
		slices.Sort(sc.hits[g])
	}

	slices.Sort(cand)
	sc.cand = cand

	var out []string

	for i, ri := range cand {
		if i > 0 && ri == cand[i-1] {
			continue
		}

		r := s.rules[ri]
		c.steps = 0

		if v, def := r.cond(c); def && v != 0 {
			c.rules[ri] = true

			if !r.private {
				out = append(out, r.name)
			}
		}
	}

	return out
}

func (s *YARAStore) scanAtoms(ctx context.Context, c *yctx) bool {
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

func (s *YARAStore) verify(c *yctx, refs []*yVariant, at int) {
	for _, v := range refs {
		if c.settled(v.str) {
			continue
		}

		if start := at - v.atomOff; start >= 0 && v.matchesAt(c, start) {
			c.record(v.str, start)
		}
	}
}

func (v *yVariant) matchesAt(c *yctx, start int) bool {
	if len(v.pat.elems) == 1 {
		_, n := v.pat.elems[0].matchLens(c.data, start)
		return n > 0 && v.bounded(c.data, start)
	}

	// A failed multi-part match allocates; the literals every match needs are
	// checked once per buffer so most candidates never get that far.
	if len(v.pat.required) > 0 && !c.requiredOK(v) {
		return false
	}

	st := c.states[v.id]
	if st == nil {
		fresh := v.pat.newState(c.data)
		st = &fresh

		if c.states == nil {
			c.states = map[int]*matchState{}
		}

		c.states[v.id] = st
	}

	return v.pat.matchAt(st, 0, start)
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
		if !hasRequired(c.data, v.pat) {
			c.req[v.id] = 2
		}

		c.reqSet = append(c.reqSet, v.id)
	}

	return c.req[v.id] == 1
}

// bounded applies the fullword modifier to a text match.
func (v *yVariant) bounded(data []byte, start int) bool {
	if !v.str.fullword {
		return true
	}

	return wordBounded(data, start, start+v.fixed, v.wide)
}

func wordBounded(data []byte, start, end int, wide bool) bool {
	alnum := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

	if wide {
		return !(start >= 2 && data[start-1] == 0 && alnum(data[start-2])) &&
			!(end+1 < len(data) && data[end+1] == 0 && alnum(data[end]))
	}

	return !(start > 0 && alnum(data[start-1])) && !(end < len(data) && alnum(data[end]))
}

// scanSlow handles what the atom pass cannot: patterns with no 3-byte literal,
// and regular expressions.
func (s *YARAStore) scanSlow(ctx context.Context, c *yctx) bool {
	for _, v := range s.slow {
		if ctx.Err() != nil {
			return false
		}

		if c.settled(v.str) || !hasRequired(c.data, v.pat) {
			continue
		}

		e := v.pat.elems[0]

		for p := e.find(c.data, 0, -1); p >= 0 && !c.settled(v.str); p = e.find(c.data, p+1, -1) {
			if v.matchesAt(c, p) {
				c.record(v.str, p)
			}
		}
	}

	for _, str := range s.regexes {
		if ctx.Err() != nil {
			return false
		}

		if len(str.lit) > 0 && !bytes.Contains(c.haystack(str.litFold), str.lit) {
			continue
		}

		if !str.needOff && !str.fullword {
			if str.re.Match(c.data) {
				c.record(str, 0)
			}

			continue
		}

		for _, m := range str.re.FindAllIndex(c.data, maxYARAOffsets) {
			if !str.fullword || wordBounded(c.data, m[0], m[1], false) {
				c.record(str, m[0])
			}
		}
	}

	return true
}

func hasRequired(data []byte, p *bytePattern) bool {
	for _, req := range p.required {
		if !bytes.Contains(data, req) {
			return false
		}
	}

	return true
}
