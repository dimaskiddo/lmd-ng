package yara

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
)

// yregex is a YARA regular expression on its way into Go's engine. Go matches
// runes, YARA matches bytes, so the data is always read as Latin-1: one rune
// per byte, which is how a byte above 0x7F, a dot and a negated class keep their
// YARA meaning. The pattern is rewritten to the same alphabet.
type yregex struct {
	re       *regexp.Regexp
	lit      []byte // a literal every match contains, to skip the regex cheaply
	litWide  []byte // lit as UTF-16LE text
	litFold  bool   // lit is lower-case and matches either case
	anchored bool   // the pattern looks at where the text starts or ends, or at a word edge
}

var (
	repeatNoMin = regexp.MustCompile(`^\{,[0-9]+\}`)

	// errRegexNocaseBytes: Go folds case across Unicode, so a byte above 0x7F
	// with nocase could match a different byte than YARA's ASCII-only folding.
	errRegexNocaseBytes = errors.New("nocase with bytes above 0x7F")

	errRegexSyntax = errors.New("regular expression form not supported")
)

const spaceChars = `\t\n\v\f\r `

// compileYRegex translates a YARA regular expression body.
func compileYRegex(body string, nocase, dotAll bool) (*yregex, error) {
	pat, anchored, high, err := translateRegex(body)
	if err != nil {
		return nil, err
	}

	if nocase && high {
		return nil, errRegexNocaseBytes
	}

	prefix := ""
	if nocase {
		prefix += "(?i)"
	}

	if dotAll {
		prefix += "(?s)"
	}

	pat = prefix + pat

	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, err
	}

	tree, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return nil, err
	}

	r := &yregex{re: re, anchored: anchored}

	if lit, fold := longestLiteral(tree); len(lit) >= 3 && !hasHighByte(string(lit)) {
		r.lit, r.litFold, r.litWide = lit, fold, widen(lit)
	}

	return r, nil
}

func hasHighByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}

	return false
}

// translateRegex rewrites a YARA regular expression as Go syntax over Latin-1
// text. It refuses what YARA does not have but Go does (flag groups, \p, \Q,
// octal escapes), so a rule is run as YARA would read it or not at all. anchored
// says the pattern depends on the edges of the text or of a word; high says it
// names a byte above 0x7F.
func translateRegex(s string) (out string, anchored, high bool, err error) {
	var sb strings.Builder

	inClass := false

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == '\\':
			if i+1 >= len(s) {
				return "", false, false, fmt.Errorf("%w: trailing backslash", errRegexSyntax)
			}

			i++
			n := s[i]

			switch {
			case n == 'x':
				if i+2 >= len(s) || !isHexChar(s[i+1]) || !isHexChar(s[i+2]) {
					return "", false, false, fmt.Errorf("%w: \\x needs two hex digits", errRegexSyntax)
				}

				high = high || s[i+1] >= '8'

				sb.WriteString(`\x`)
				sb.WriteString(s[i+1 : i+3])

				i += 2

			case strings.IndexByte("tnrfawWdD", n) >= 0:
				sb.WriteByte('\\')
				sb.WriteByte(n)

			case n == 's':
				if inClass {
					sb.WriteString(spaceChars)
				} else {
					sb.WriteString("[" + spaceChars + "]")
				}

			case n == 'S' && !inClass:
				sb.WriteString("[^" + spaceChars + "]")

			case (n == 'b' || n == 'B') && !inClass:
				anchored = true

				sb.WriteByte('\\')
				sb.WriteByte(n)

			case n < 0x80 && !isAlnum(n):
				sb.WriteByte('\\')
				sb.WriteByte(n)

			default:
				return "", false, false, fmt.Errorf("%w: \\%c", errRegexSyntax, n)
			}

		case c >= 0x80:
			high = true

			fmt.Fprintf(&sb, `\x%02x`, c)

		case inClass:
			if c == ']' {
				inClass = false
			}

			sb.WriteByte(c)

		case c == '[':
			inClass = true

			sb.WriteByte(c)

			if i+1 < len(s) && s[i+1] == '^' {
				i++

				sb.WriteByte('^')
			}

			// A "]" first in a class is a member, not the end.
			if i+1 < len(s) && s[i+1] == ']' {
				i++

				sb.WriteString(`\]`)
			}

		case c == '(' && i+1 < len(s) && s[i+1] == '?':
			return "", false, false, fmt.Errorf("%w: (?", errRegexSyntax)

		case c == '^' || c == '$':
			anchored = true

			sb.WriteByte(c)

		case c == '{' && repeatNoMin.MatchString(s[i:]):
			sb.WriteString("{0")

		default:
			sb.WriteByte(c)
		}
	}

	return sb.String(), anchored, high, nil
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// latin1 is a buffer seen as text with one rune per byte, which is what the
// compiled expressions run on. Without a byte above 0x7F the text is the buffer.
type latin1 struct {
	text []byte
	high []int  // where in text each rune made from a byte above 0x7F starts
	own  []byte // storage for text when it is not the buffer itself
}

// newLatin1 reads b as Latin-1 text, reusing the storage of buf when given.
func newLatin1(b []byte, buf *latin1) *latin1 {
	l := buf
	if l == nil {
		l = &latin1{}
	}

	l.high = l.high[:0]

	n := 0

	for _, c := range b {
		if c >= 0x80 {
			n++
		}
	}

	if n == 0 {
		l.text = b

		return l
	}

	l.own = slices.Grow(l.own[:0], len(b)+n)

	for _, c := range b {
		if c >= 0x80 {
			l.high = append(l.high, len(l.own))
			l.own = append(l.own, 0xC0|c>>6, 0x80|c&0x3F)

			continue
		}

		l.own = append(l.own, c)
	}

	l.text = l.own

	return l
}

// orig maps an offset in the text, at a rune boundary, to the offset in the buffer.
func (l *latin1) orig(u int) int {
	if len(l.high) == 0 {
		return u
	}

	return u - sort.SearchInts(l.high, u)
}

func (r *yregex) matches(l *latin1) bool { return r.re.Match(l.text) }

// matchesSome reports whether the pattern matches a non-empty part of s, which
// is what the import matching of YARA asks.
func (r *yregex) matchesSome(s string) bool {
	loc := r.re.FindIndex(newLatin1([]byte(s), nil).text)

	return loc != nil && loc[1] > loc[0]
}

// matchString reports whether the pattern occurs in s.
func (r *yregex) matchString(s string) bool { return r.matches(newLatin1([]byte(s), nil)) }

// yregexWindow is how far from its start a match is looked for first, which is
// the reach libyara gives a regular expression.
const yregexWindow = 4096

// findAll returns up to max matches, as offsets and ends in the buffer. Like
// libyara it finds one at every place a match starts, so they may overlap. A
// pattern that looks at the edges of the text cannot be run on a part of it and
// gets the matches that do not overlap.
func (r *yregex) findAll(l *latin1, max int) [][2]int {
	text := l.text
	out := make([][2]int, 0, min(max, 8))

	if r.anchored {
		for _, m := range r.re.FindAllIndex(text, max) {
			out = append(out, [2]int{l.orig(m[0]), l.orig(m[1])})
		}

		return out
	}

	for p := 0; p <= len(text) && len(out) < max; {
		end := min(len(text), p+yregexWindow)

		// A match that fills the window may go on past it, so only one that stops
		// inside is taken as it is.
		loc := r.re.FindIndex(text[p:end])
		if loc == nil || loc[1] == end-p && end < len(text) {
			if loc = r.re.FindIndex(text[p:]); loc == nil {
				break
			}
		}

		out = append(out, [2]int{l.orig(p + loc[0]), l.orig(p + loc[1])})
		p += loc[0] + 1
	}

	return out
}

// findAllWide matches the pattern against UTF-16LE text: every character must
// be followed by a zero byte. It reports offsets and lengths in the original
// data. Each run of characters is matched on its own, so a pattern that looks at
// the edges of the text is refused when the string is compiled.
func (r *yregex) findAllWide(data []byte, max int) [][2]int {
	var (
		out [][2]int
		buf latin1
	)

	for align := 0; align < 2 && len(out) < max; align++ {
		var run []byte

		runStart := 0

		flush := func() {
			if len(run) == 0 {
				return
			}

			l := newLatin1(run, &buf)

			for _, m := range r.findAll(l, max-len(out)) {
				out = append(out, [2]int{runStart + 2*m[0], 2 * (m[1] - m[0])})
			}

			run = run[:0]
		}

		for i := align; i+1 < len(data); i += 2 {
			if data[i+1] != 0 {
				flush()
				continue
			}

			if len(run) == 0 {
				runStart = i
			}

			run = append(run, data[i])
		}

		flush()
	}

	return out
}

// longestLiteral returns the longest literal every match of n must contain. For
// a case-insensitive one the bytes are lower-cased and fold is true.
func longestLiteral(n *syntax.Regexp) (lit []byte, fold bool) {
	switch n.Op {
	case syntax.OpLiteral:
		fold = n.Flags&syntax.FoldCase != 0
		lit = []byte(string(n.Rune))

		if fold {
			lit = bytes.ToLower(lit)
		}

		return lit, fold

	case syntax.OpCapture, syntax.OpPlus:
		return longestLiteral(n.Sub[0])

	case syntax.OpConcat:
		for _, sub := range n.Sub {
			if l, f := longestLiteral(sub); len(l) > len(lit) {
				lit, fold = l, f
			}
		}
	}

	return lit, fold
}
