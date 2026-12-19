package clamav

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// maxGap bounds a gap count. Real signatures stay far below it; a huge value
// would overflow the offset arithmetic of a matcher that adds gaps together.
const maxGap = 1 << 24

// matchBudget caps the work spent on one signature against one buffer. Gaps
// make matching a search; a crafted file must not turn it into a stall.
const matchBudget = 500_000

// maskedByte matches b when b&mask == value. A literal byte has mask 0xFF, a
// ?? wildcard mask 0x00, and a nibble wildcard (a? or ?a) 0xF0 or 0x0F.
type maskedByte struct {
	value, mask byte
}

// element is a fixed-width run of masked bytes, or an alternation of them.
type element struct {
	alts [][]maskedByte
	// literal holds the bytes when the element is one fully literal run, so
	// candidates can be found with bytes.Index.
	literal []byte
}

func (e *element) matchLens(region []byte, pos int) (ends [8]int, n int) {
	for _, alt := range e.alts {
		if pos+len(alt) > len(region) {
			continue
		}

		ok := true
		for i, mb := range alt {
			if region[pos+i]&mb.mask != mb.value {
				ok = false
				break
			}
		}

		if ok && n < len(ends) {
			ends[n] = pos + len(alt)
			n++
		}
	}

	return ends, n
}

// find returns the first start in [from, maxStart] where the element matches,
// or -1. maxStart < 0 means no upper bound.
func (e *element) find(region []byte, from, maxStart int) int {
	if from > len(region) || (maxStart >= 0 && from > maxStart) {
		return -1
	}

	if e.literal != nil {
		window := region[from:]
		if maxStart >= 0 && maxStart+len(e.literal) < len(region) {
			window = region[from : maxStart+len(e.literal)]
		}

		if i := bytes.Index(window, e.literal); i >= 0 {
			return from + i
		}

		return -1
	}

	last := len(region) - 1
	if maxStart >= 0 && maxStart < last {
		last = maxStart
	}

	for p := from; p <= last; p++ {
		if _, n := e.matchLens(region, p); n > 0 {
			return p
		}
	}

	return -1
}

// gap is the number of arbitrary bytes between two elements; max < 0 is unbounded.
type gap struct {
	min, max int
}

// bytePattern is a ClamAV body signature matched on raw bytes. Go's regexp
// operates on UTF-8 runes, so it can neither match bytes >= 0x80 nor express
// gaps above 1000.
type bytePattern struct {
	elems []element
	gaps  []gap // gaps[i] sits between elems[i] and elems[i+1]

	// required are literal runs every match must contain; checking them first
	// rejects most buffers with a single bytes.Contains each.
	required [][]byte

	staticBytes int
}

// parseBytePattern parses the hex body syntax: byte pairs, ?? and nibble
// wildcards, * and {n} {-n} {n-} {n-m} gaps, and (aa|bbcc) alternates.
func parseBytePattern(hexSig string) (*bytePattern, error) {
	var (
		elems   []element
		gaps    []gap
		run     []maskedByte
		pending *gap
	)

	addElement := func(e element) {
		if len(elems) > 0 {
			g := gap{}
			if pending != nil {
				g = *pending
			}
			gaps = append(gaps, g)
		}

		pending = nil
		elems = append(elems, e)
	}

	flushRun := func() {
		if len(run) > 0 {
			addElement(element{alts: [][]maskedByte{run}})
			run = nil
		}
	}

	addGap := func(g gap) {
		flushRun()

		if pending == nil {
			pending = &g
			return
		}

		// Adjacent gaps combine: bounds add, unbounded stays unbounded.
		pending.min = min(pending.min+g.min, maxGap)
		if pending.max < 0 || g.max < 0 {
			pending.max = -1
		} else {
			pending.max = min(pending.max+g.max, maxGap)
		}
	}

	for i := 0; i < len(hexSig); {
		switch c := hexSig[i]; {
		case c == '(':
			end := strings.IndexByte(hexSig[i:], ')')
			if end < 0 {
				return nil, fmt.Errorf("unmatched '(' at position %d", i)
			}

			alts, err := parseAlternates(hexSig[i+1 : i+end])
			if err != nil {
				return nil, fmt.Errorf("alternates at position %d: %w", i, err)
			}

			flushRun()
			addElement(element{alts: alts})
			i += end + 1

		case c == '{':
			end := strings.IndexByte(hexSig[i:], '}')
			if end < 0 {
				return nil, fmt.Errorf("unmatched '{' at position %d", i)
			}

			g, err := parseGap(hexSig[i+1 : i+end])
			if err != nil {
				return nil, fmt.Errorf("gap at position %d: %w", i, err)
			}

			addGap(g)
			i += end + 1

		case c == '*':
			addGap(gap{min: 0, max: -1})
			i++

		case c == '!':
			return nil, fmt.Errorf("negation '!' not supported at position %d", i)

		case isHexChar(c) || c == '?':
			if i+1 >= len(hexSig) {
				return nil, fmt.Errorf("incomplete byte at position %d", i)
			}

			mb, err := parseMaskedByte(hexSig[i], hexSig[i+1])
			if err != nil {
				return nil, fmt.Errorf("position %d: %w", i, err)
			}

			run = append(run, mb)
			i += 2

		default:
			return nil, fmt.Errorf("unexpected character %q at position %d", c, i)
		}
	}

	flushRun()

	if len(elems) == 0 {
		return nil, fmt.Errorf("pattern has no bytes")
	}

	p := &bytePattern{elems: elems, gaps: gaps}
	p.finish()

	return p, nil
}

// parseMaskedByte decodes one byte given as two hex digits or wildcards.
func parseMaskedByte(high, low byte) (maskedByte, error) {
	switch {
	case high == '?' && low == '?':
		return maskedByte{}, nil

	case high == '?':
		v, ok := hexDigitValue(low)
		if !ok {
			return maskedByte{}, fmt.Errorf("invalid hex digit %q", low)
		}

		return maskedByte{value: v, mask: 0x0F}, nil

	case low == '?':
		v, ok := hexDigitValue(high)
		if !ok {
			return maskedByte{}, fmt.Errorf("invalid hex digit %q", high)
		}

		return maskedByte{value: v << 4, mask: 0xF0}, nil
	}

	h, okH := hexDigitValue(high)
	l, okL := hexDigitValue(low)
	if !okH || !okL {
		return maskedByte{}, fmt.Errorf("invalid hex digits %q%q", high, low)
	}

	return maskedByte{value: h<<4 | l, mask: 0xFF}, nil
}

func isHexChar(c byte) bool {
	_, ok := hexDigitValue(c)
	return ok
}

func hexDigitValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true

	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true

	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}

	return 0, false
}

// maxAlternates keeps one element's candidate ends within matchLens's fixed array.
const maxAlternates = 8

func parseAlternates(content string) ([][]maskedByte, error) {
	var alts [][]maskedByte

	for _, part := range strings.Split(content, "|") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if len(part)%2 != 0 {
			return nil, fmt.Errorf("odd-length alternate %q", part)
		}

		alt := make([]maskedByte, 0, len(part)/2)
		for i := 0; i < len(part); i += 2 {
			mb, err := parseMaskedByte(part[i], part[i+1])
			if err != nil {
				return nil, fmt.Errorf("alternate %q: %w", part, err)
			}

			alt = append(alt, mb)
		}

		alts = append(alts, alt)
	}

	if len(alts) == 0 {
		return nil, fmt.Errorf("empty alternation group")
	}

	if len(alts) > maxAlternates {
		return nil, fmt.Errorf("%d alternates exceed the supported %d", len(alts), maxAlternates)
	}

	return alts, nil
}

// parseGap decodes the inside of {...}: n, -n, n-, or n-m.
func parseGap(content string) (gap, error) {
	content = strings.TrimSpace(content)

	atoi := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > maxGap {
			return 0, fmt.Errorf("invalid count %q", s)
		}

		return n, nil
	}

	lo, hi, found := strings.Cut(content, "-")
	if !found {
		n, err := atoi(content)
		return gap{min: n, max: n}, err
	}

	switch {
	case lo == "":
		n, err := atoi(hi)
		return gap{min: 0, max: n}, err

	case hi == "":
		n, err := atoi(lo)
		return gap{min: n, max: -1}, err
	}

	min, err := atoi(lo)
	if err != nil {
		return gap{}, err
	}

	max, err := atoi(hi)
	if err != nil {
		return gap{}, err
	}

	if max < min {
		return gap{}, fmt.Errorf("upper bound %d below lower bound %d", max, min)
	}

	return gap{min: min, max: max}, nil
}

// finish derives literals, required runs and the static byte count.
func (p *bytePattern) finish() {
	seen := map[string]bool{}

	for i := range p.elems {
		e := &p.elems[i]

		if len(e.alts) == 1 {
			if lit, ok := literalOf(e.alts[0]); ok {
				e.literal = lit

				if len(lit) >= 3 && !seen[string(lit)] && len(p.required) < 8 {
					seen[string(lit)] = true
					p.required = append(p.required, lit)
				}
			}
		}

		// An alternation contributes only what every alternative guarantees.
		least := math.MaxInt
		for _, alt := range e.alts {
			n := 0
			for _, mb := range alt {
				if mb.mask == 0xFF {
					n++
				}
			}

			least = min(least, n)
		}

		p.staticBytes += least
	}
}

func literalOf(run []maskedByte) ([]byte, bool) {
	lit := make([]byte, len(run))
	for i, mb := range run {
		if mb.mask != 0xFF {
			return nil, false
		}

		lit[i] = mb.value
	}

	return lit, true
}

// match reports whether the pattern occurs in region with its first byte at an
// offset <= maxStart (maxStart < 0 means anywhere).
func (p *bytePattern) match(region []byte, maxStart int) bool {
	if !hasRequired(region, p) {
		return false
	}

	st := p.newState(region)

	for start := p.elems[0].find(region, 0, maxStart); start >= 0; start = p.elems[0].find(region, start+1, maxStart) {
		if p.matchAt(&st, 0, start) {
			return true
		}

		if st.budget--; st.budget <= 0 {
			return false
		}
	}

	return false
}

type matchState struct {
	region []byte
	budget int
	failed map[[2]int]struct{}

	// noneFrom[i] is the smallest position from which an unbounded search for
	// element i found nothing, so any later search for it is skipped. Without
	// it a file full of first-element hits makes every one rescan the buffer.
	noneFrom []int
}

func (p *bytePattern) newState(region []byte) matchState {
	st := matchState{region: region, budget: matchBudget, noneFrom: make([]int, len(p.elems))}
	for i := range st.noneFrom {
		st.noneFrom[i] = math.MaxInt
	}

	return st
}

// matchAt reports whether elems[i:] match with elems[i] starting at pos. Every
// start inside a gap's window is tried: a later occurrence can satisfy a
// bounded gap further on where the earliest one cannot. Failed (element,
// position) states are remembered so repeated sub-searches cost nothing.
func (p *bytePattern) matchAt(st *matchState, i, pos int) bool {
	key := [2]int{i, pos}
	if _, dead := st.failed[key]; dead {
		return false
	}

	ends, n := p.elems[i].matchLens(st.region, pos)

	for k := 0; k < n; k++ {
		if i == len(p.elems)-1 {
			return true
		}

		g := p.gaps[i]
		from := ends[k] + g.min

		hi := -1
		if g.max >= 0 {
			hi = ends[k] + g.max
		}

		for at := from; hi >= 0 || at < st.noneFrom[i+1]; {
			next := p.elems[i+1].find(st.region, at, hi)
			if next < 0 {
				if hi < 0 {
					st.noneFrom[i+1] = min(st.noneFrom[i+1], at)
				}

				break
			}

			if st.budget--; st.budget <= 0 {
				return false
			}

			if p.matchAt(st, i+1, next) {
				return true
			}

			at = next + 1
		}
	}

	if st.failed == nil {
		st.failed = make(map[[2]int]struct{})
	}
	st.failed[key] = struct{}{}

	return false
}
