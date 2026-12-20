package yara

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/dimaskiddo/lmd-ng/pkg/bytepattern"
)

type ytokKind int

const (
	ytEOF ytokKind = iota
	ytIdent
	ytStrID
	ytCount
	ytOffset
	ytLength
	ytNum
	ytFloat
	ytStr
	ytPunct
)

type ytok struct {
	kind ytokKind
	text string
	num  int64
	f    float64
	pos  int
}

// ylexer reads YARA source on demand. The parser also asks it for raw string
// values (text, hex, regex), whose syntax a token stream cannot express.
type ylexer struct {
	src    string
	pos    int
	peeked *ytok

	// lineAt is called once per syntax error, in increasing order, so it counts
	// from the last answer instead of from the start of a file a hostile
	// source can make full of errors.
	linePos, lineNum int
}

var ruleStart = regexp.MustCompile(`(?m)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+[A-Za-z_]`)

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentChar(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

func (l *ylexer) lineAt(pos int) int {
	pos = min(pos, len(l.src))
	if pos < l.linePos {
		l.linePos, l.lineNum = 0, 1
	}

	if l.lineNum == 0 {
		l.lineNum = 1
	}

	l.lineNum += strings.Count(l.src[l.linePos:pos], "\n")
	l.linePos = pos

	return l.lineNum
}

func (l *ylexer) skipSpace() {
	for l.pos < len(l.src) {
		switch c := l.src[l.pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.pos++

		case strings.HasPrefix(l.src[l.pos:], "//"):
			end := strings.IndexByte(l.src[l.pos:], '\n')
			if end < 0 {
				l.pos = len(l.src)
			} else {
				l.pos += end
			}

		case strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				l.pos = len(l.src)
			} else {
				l.pos += end + 4
			}

		default:
			return
		}
	}
}

func (l *ylexer) peek() ytok {
	if l.peeked == nil {
		t := l.lex()
		l.peeked = &t
	}

	return *l.peeked
}

// peek2 returns the token after the next one, without consuming either.
func (l *ylexer) peek2() ytok {
	l.peek()

	saved := l.pos
	t := l.lex()
	l.pos = saved

	return t
}

func (l *ylexer) next() ytok {
	t := l.peek()
	l.peeked = nil

	return t
}

func (l *ylexer) lex() ytok {
	l.skipSpace()

	start := l.pos
	if start >= len(l.src) {
		return ytok{kind: ytEOF, pos: start}
	}

	word := func(from int) string {
		end := from
		for end < len(l.src) && isIdentChar(l.src[end]) {
			end++
		}

		return l.src[from:end]
	}

	switch c := l.src[start]; {
	case isIdentStart(c):
		w := word(start)
		l.pos += len(w)

		return ytok{kind: ytIdent, text: w, pos: start}

	case c == '$' || c == '#' || c == '@' || c == '!' && !(start+1 < len(l.src) && l.src[start+1] == '='):
		w := word(start + 1)
		l.pos += 1 + len(w)

		var kind ytokKind

		switch c {
		case '$':
			kind = ytStrID
		case '#':
			kind = ytCount
		case '@':
			kind = ytOffset
		default:
			kind = ytLength
		}

		return ytok{kind: kind, text: string(c) + w, pos: start}

	case c >= '0' && c <= '9':
		return l.number()

	case c == '"':
		end := start + 1
		for end < len(l.src) && l.src[end] != '"' && l.src[end] != '\n' {
			if l.src[end] == '\\' {
				end++
			}

			end++
		}

		end = min(end, len(l.src))
		l.pos = end

		if end >= len(l.src) || l.src[end] != '"' {
			return ytok{kind: ytPunct, text: "unterminated string", pos: start}
		}

		l.pos++

		return ytok{kind: ytStr, text: l.src[start+1 : end], pos: start}
	}

	for _, op := range []string{"==", "!=", "<=", ">=", "<<", ">>", ".."} {
		if strings.HasPrefix(l.src[start:], op) {
			l.pos += 2

			return ytok{kind: ytPunct, text: op, pos: start}
		}
	}

	l.pos++

	return ytok{kind: ytPunct, text: string(l.src[start]), pos: start}
}

func isDigitOf(base int, c byte) bool {
	switch base {
	case 8:
		return c >= '0' && c <= '7'
	case 16:
		return isHexChar(c)
	}

	return c >= '0' && c <= '9'
}

func (l *ylexer) number() ytok {
	start := l.pos
	base := 10

	switch {
	case strings.HasPrefix(l.src[start:], "0x"):
		base = 16
		l.pos += 2

	case strings.HasPrefix(l.src[start:], "0o"):
		base = 8
		l.pos += 2
	}

	digits := l.pos
	for l.pos < len(l.src) && isDigitOf(base, l.src[l.pos]) {
		l.pos++
	}

	// "1.5" is a float; "1..5" is a range.
	if base == 10 && l.pos+1 < len(l.src) && l.src[l.pos] == '.' && l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9' {
		end := l.pos + 1
		for end < len(l.src) && l.src[end] >= '0' && l.src[end] <= '9' {
			end++
		}

		f, err := strconv.ParseFloat(l.src[start:end], 64)
		if err != nil {
			return ytok{kind: ytPunct, text: "number out of range", pos: start}
		}

		l.pos = end

		return ytok{kind: ytFloat, f: f, text: l.src[start:end], pos: start}
	}

	n, err := strconv.ParseInt(l.src[digits:l.pos], base, 64)

	var shift uint

	// Only a decimal number takes a size suffix, as in libyara.
	switch {
	case base != 10:
	case strings.HasPrefix(l.src[l.pos:], "KB"):
		shift = 10
		l.pos += 2

	case strings.HasPrefix(l.src[l.pos:], "MB"):
		shift = 20
		l.pos += 2
	}

	if err != nil || n > math.MaxInt64>>shift {
		return ytok{kind: ytPunct, text: "number out of range", pos: start}
	}

	return ytok{kind: ytNum, num: n << shift, text: l.src[start:l.pos], pos: start}
}

// rawValue reads the value after "=" in the strings section: a quoted string,
// a { hex } body, or a /regex/ with its flags.
func (l *ylexer) rawValue() (kind byte, body, flags string, err error) {
	l.skipSpace()

	if l.pos >= len(l.src) {
		return 0, "", "", fmt.Errorf("string value missing")
	}

	switch c := l.src[l.pos]; c {
	case '"':
		t := l.next()
		if t.kind != ytStr {
			return 0, "", "", errors.New("unterminated string")
		}

		return '"', t.text, "", nil

	case '{':
		end := strings.IndexByte(l.src[l.pos:], '}')
		if end < 0 {
			return 0, "", "", fmt.Errorf("unterminated hex string")
		}

		body = l.src[l.pos+1 : l.pos+end]
		l.pos += end + 1

		return '{', body, "", nil

	case '/':
		i := l.pos + 1
		for i < len(l.src) && l.src[i] != '/' {
			if l.src[i] == '\\' {
				i++
			}

			if i >= len(l.src) || l.src[i] == '\n' {
				return 0, "", "", fmt.Errorf("unterminated regular expression")
			}

			i++
		}

		if i >= len(l.src) {
			return 0, "", "", fmt.Errorf("unterminated regular expression")
		}

		body = l.src[l.pos+1 : i]
		i++

		f := i
		for i < len(l.src) && (l.src[i] == 'i' || l.src[i] == 's') {
			i++
		}

		l.pos = i

		return '/', body, l.src[f:i], nil
	}

	return 0, "", "", fmt.Errorf("unexpected %q in string value", l.src[l.pos])
}

// resync moves to the next rule header at or after from, or to the end.
func (l *ylexer) resync(from int) {
	l.peeked = nil
	l.pos = len(l.src)

	if from > 0 && from <= len(l.src) && l.src[from-1] != '\n' {
		nl := strings.IndexByte(l.src[from:], '\n')
		if nl < 0 {
			return
		}

		from += nl + 1
	}

	if loc := ruleStart.FindStringIndex(l.src[min(from, len(l.src)):]); loc != nil {
		l.pos = from + loc[0]
	}
}

// unescapeText decodes a YARA string literal body.
func unescapeText(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))

	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}

		i++
		if i >= len(s) {
			return nil, fmt.Errorf("dangling backslash")
		}

		switch s[i] {
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case '\\', '"':
			out = append(out, s[i])
		case 'x':
			if i+2 >= len(s) {
				return nil, fmt.Errorf("short \\x escape")
			}

			h, okH := bytepattern.HexDigit(s[i+1])
			l, okL := bytepattern.HexDigit(s[i+2])

			if !okH || !okL {
				return nil, fmt.Errorf("bad \\x escape")
			}

			out = append(out, h<<4|l)
			i += 2
		default:
			return nil, fmt.Errorf("unknown escape \\%c", s[i])
		}
	}

	return out, nil
}
