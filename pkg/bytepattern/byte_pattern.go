// Package bytepattern matches hex signatures with wildcards, gaps and
// alternates against raw bytes.
//
// It reads the body-signature syntax of ClamAV (byte pairs, ?? and nibble
// wildcards, * and {n} {-n} {n-} {n-m} gaps, (aa|bbcc) alternates) and, when
// asked, YARA's ~XX negated bytes. Go's regexp works on UTF-8 runes, so it can
// neither match bytes of 0x80 and above nor express large gaps; this package
// does, with a work budget so a crafted buffer cannot stall a match.
package bytepattern

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// MaxGap bounds a gap count. Real signatures stay far below it; a huge value
// would overflow the offset arithmetic of a matcher that adds gaps together.
const MaxGap = 1 << 24

// matchBudget caps the work spent on one signature against one buffer. Gaps
// make matching a search; a crafted file must not turn it into a stall.
const matchBudget = 500_000

// MaskedByte matches b when b&Mask == Value, or, with Not set (YARA's ~XX),
// when it is not. A literal byte has mask 0xFF, a ?? wildcard mask 0x00, and a
// nibble wildcard (a? or ?a) 0xF0 or 0x0F.
type MaskedByte struct {
	Value, Mask byte
	Not         bool
}

// Element is a fixed-width run of masked bytes, or an alternation of them.
type Element struct {
	// Alts holds the alternatives; a plain run has one. Read-only.
	Alts [][]MaskedByte
	// literal holds the bytes when the element is one fully literal run, so
	// candidates can be found with bytes.Index.
	literal []byte
}

// MatchLens lists where each alternative that matches at pos ends. At most
// MaxAlternates are reported.
func (e *Element) MatchLens(region []byte, pos int) (ends [MaxAlternates]int, n int) {
	for _, alt := range e.Alts {
		if pos+len(alt) > len(region) {
			continue
		}

		ok := true
		for i, mb := range alt {
			if (region[pos+i]&mb.Mask == mb.Value) == mb.Not {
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

// Find returns the first start in [from, maxStart] where the element matches,
// or -1. maxStart < 0 means no upper bound.
func (e *Element) Find(region []byte, from, maxStart int) int {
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
		if _, n := e.MatchLens(region, p); n > 0 {
			return p
		}
	}

	return -1
}

// Gap is the number of arbitrary bytes between two elements; Max < 0 is unbounded.
type Gap struct {
	Min, Max int
}

// Pattern is a parsed signature. Its fields are read-only.
type Pattern struct {
	Elems []Element
	Gaps  []Gap // Gaps[i] sits between Elems[i] and Elems[i+1]

	// Required are literal runs every match must contain; checking them first
	// rejects most buffers with a single bytes.Contains each.
	Required [][]byte

	// StaticBytes counts the bytes every match fixes exactly, a measure of how
	// specific the signature is.
	StaticBytes int
}

// Options changes how a signature is read.
type Options struct {
	// AllowNot accepts "~XX", a byte that is anything but XX (YARA hex strings).
	AllowNot bool
}

// Parse parses the hex body syntax: byte pairs, ?? and nibble wildcards,
// * and {n} {-n} {n-} {n-m} gaps, and (aa|bbcc) alternates.
func Parse(hexSig string) (*Pattern, error) {
	return ParseOptions(hexSig, Options{})
}

// ParseOptions is Parse with the extensions in o.
func ParseOptions(hexSig string, o Options) (*Pattern, error) {
	allowNot := o.AllowNot

	var (
		elems   []Element
		gaps    []Gap
		run     []MaskedByte
		pending *Gap
	)

	addElement := func(e Element) {
		if len(elems) > 0 {
			g := Gap{}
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
			addElement(Element{Alts: [][]MaskedByte{run}})
			run = nil
		}
	}

	addGap := func(g Gap) {
		flushRun()

		if pending == nil {
			pending = &g
			return
		}

		// Adjacent gaps combine: bounds add, unbounded stays unbounded.
		pending.Min = min(pending.Min+g.Min, MaxGap)
		if pending.Max < 0 || g.Max < 0 {
			pending.Max = -1
		} else {
			pending.Max = min(pending.Max+g.Max, MaxGap)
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
			addElement(Element{Alts: alts})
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
			addGap(Gap{Min: 0, Max: -1})
			i++

		case c == '!':
			return nil, fmt.Errorf("negation '!' not supported at position %d", i)

		case c == '~' && allowNot:
			if i+2 >= len(hexSig) {
				return nil, fmt.Errorf("incomplete negated byte at position %d", i)
			}

			mb, err := parseMaskedByte(hexSig[i+1], hexSig[i+2])
			if err != nil {
				return nil, fmt.Errorf("position %d: %w", i, err)
			}

			if mb.Mask == 0 {
				return nil, fmt.Errorf("a wildcard cannot be negated at position %d", i)
			}

			mb.Not = true
			run = append(run, mb)
			i += 3

		case isHexDigit(c) || c == '?':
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

	p := &Pattern{Elems: elems, Gaps: gaps}
	p.finish()

	return p, nil
}

// FromRun builds a pattern of one fixed-width run of masked bytes.
func FromRun(run []MaskedByte) *Pattern {
	p := &Pattern{Elems: []Element{{Alts: [][]MaskedByte{run}}}}
	p.finish()

	return p
}

// parseMaskedByte decodes one byte given as two hex digits or wildcards.
func parseMaskedByte(high, low byte) (MaskedByte, error) {
	switch {
	case high == '?' && low == '?':
		return MaskedByte{}, nil

	case high == '?':
		v, ok := HexDigit(low)
		if !ok {
			return MaskedByte{}, fmt.Errorf("invalid hex digit %q", low)
		}

		return MaskedByte{Value: v, Mask: 0x0F}, nil

	case low == '?':
		v, ok := HexDigit(high)
		if !ok {
			return MaskedByte{}, fmt.Errorf("invalid hex digit %q", high)
		}

		return MaskedByte{Value: v << 4, Mask: 0xF0}, nil
	}

	h, okH := HexDigit(high)
	l, okL := HexDigit(low)
	if !okH || !okL {
		return MaskedByte{}, fmt.Errorf("invalid hex digits %q%q", high, low)
	}

	return MaskedByte{Value: h<<4 | l, Mask: 0xFF}, nil
}

func isHexDigit(c byte) bool {
	_, ok := HexDigit(c)
	return ok
}

// HexDigit returns the value of one hex digit, and whether c is one.
func HexDigit(c byte) (byte, bool) {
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

// MaxAlternates is how many alternatives one element may have, so its candidate
// ends fit the fixed array of MatchLens.
const MaxAlternates = 8

func parseAlternates(content string) ([][]MaskedByte, error) {
	var alts [][]MaskedByte

	for _, part := range strings.Split(content, "|") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if len(part)%2 != 0 {
			return nil, fmt.Errorf("odd-length alternate %q", part)
		}

		alt := make([]MaskedByte, 0, len(part)/2)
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

	if len(alts) > MaxAlternates {
		return nil, fmt.Errorf("%d alternates exceed the supported %d", len(alts), MaxAlternates)
	}

	return alts, nil
}

// parseGap decodes the inside of {...}: n, -n, n-, or n-m.
func parseGap(content string) (Gap, error) {
	content = strings.TrimSpace(content)

	atoi := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > MaxGap {
			return 0, fmt.Errorf("invalid count %q", s)
		}

		return n, nil
	}

	lo, hi, found := strings.Cut(content, "-")
	if !found {
		n, err := atoi(content)
		return Gap{Min: n, Max: n}, err
	}

	switch {
	case lo == "":
		n, err := atoi(hi)
		return Gap{Min: 0, Max: n}, err

	case hi == "":
		n, err := atoi(lo)
		return Gap{Min: n, Max: -1}, err
	}

	min, err := atoi(lo)
	if err != nil {
		return Gap{}, err
	}

	max, err := atoi(hi)
	if err != nil {
		return Gap{}, err
	}

	if max < min {
		return Gap{}, fmt.Errorf("upper bound %d below lower bound %d", max, min)
	}

	return Gap{Min: min, Max: max}, nil
}

// finish derives literals, required runs and the static byte count.
func (p *Pattern) finish() {
	seen := map[string]bool{}

	for i := range p.Elems {
		e := &p.Elems[i]

		if len(e.Alts) == 1 {
			if lit, ok := literalOf(e.Alts[0]); ok {
				e.literal = lit

				if len(lit) >= 3 && !seen[string(lit)] && len(p.Required) < 8 {
					seen[string(lit)] = true
					p.Required = append(p.Required, lit)
				}
			}
		}

		// An alternation contributes only what every alternative guarantees.
		least := math.MaxInt
		for _, alt := range e.Alts {
			n := 0
			for _, mb := range alt {
				if mb.Mask == 0xFF && !mb.Not {
					n++
				}
			}

			least = min(least, n)
		}

		p.StaticBytes += least
	}
}

func literalOf(run []MaskedByte) ([]byte, bool) {
	lit := make([]byte, len(run))
	for i, mb := range run {
		if mb.Mask != 0xFF || mb.Not {
			return nil, false
		}

		lit[i] = mb.Value
	}

	return lit, true
}

// HasRequired reports whether data holds every literal run a match needs.
func (p *Pattern) HasRequired(data []byte) bool {
	for _, req := range p.Required {
		if !bytes.Contains(data, req) {
			return false
		}
	}

	return true
}

// Match reports whether the pattern occurs in region with its first byte at an
// offset <= maxStart (maxStart < 0 means anywhere).
func (p *Pattern) Match(region []byte, maxStart int) bool {
	if !p.HasRequired(region) {
		return false
	}

	st := p.NewState(region)

	for start := p.Elems[0].Find(region, 0, maxStart); start >= 0; start = p.Elems[0].Find(region, start+1, maxStart) {
		if p.MatchAt(&st, 0, start) {
			return true
		}

		if st.budget--; st.budget <= 0 {
			return false
		}
	}

	return false
}

// State is the search state of one pattern against one buffer: the work budget
// and the dead ends already seen. Reuse it across starts in the same buffer.
type State struct {
	region []byte
	budget int
	failed map[[2]int]struct{}
	end    int // where the last successful match ended

	// noneFrom[i] is the smallest position from which an unbounded search for
	// element i found nothing, so any later search for it is skipped. Without
	// it a file full of first-element hits makes every one rescan the buffer.
	noneFrom []int
}

// NewState starts a search of p in region.
func (p *Pattern) NewState(region []byte) State {
	st := State{region: region, budget: matchBudget, noneFrom: make([]int, len(p.Elems))}
	for i := range st.noneFrom {
		st.noneFrom[i] = math.MaxInt
	}

	return st
}

// End is where the last successful MatchAt ended.
func (st *State) End() int { return st.end }

// MatchAt reports whether Elems[i:] match with Elems[i] starting at pos. Every
// start inside a gap's window is tried, and failed (element, position) states
// are remembered so a repeated sub-search costs nothing.
func (p *Pattern) MatchAt(st *State, i, pos int) bool {
	key := [2]int{i, pos}
	if _, dead := st.failed[key]; dead {
		return false
	}

	ends, n := p.Elems[i].MatchLens(st.region, pos)

	for k := 0; k < n; k++ {
		if i == len(p.Elems)-1 {
			st.end = ends[k]
			return true
		}

		g := p.Gaps[i]
		from := ends[k] + g.Min

		hi := -1
		if g.Max >= 0 {
			hi = ends[k] + g.Max
		}

		for at := from; hi >= 0 || at < st.noneFrom[i+1]; {
			next := p.Elems[i+1].Find(st.region, at, hi)
			if next < 0 {
				if hi < 0 {
					st.noneFrom[i+1] = min(st.noneFrom[i+1], at)
				}

				break
			}

			if st.budget--; st.budget <= 0 {
				return false
			}

			if p.MatchAt(st, i+1, next) {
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

// ByteCost ranks how often a byte shows up in ordinary files. An atom made of
// rare bytes yields few false candidates, so a lower cost is a better atom.
func ByteCost(b byte) int {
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
