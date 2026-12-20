// Package disinfect removes injected code from infected files with maldet's
// cleaner rules. The rules are shell scripts that call sed; they are read as
// data and never executed.
package disinfect

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// maxLine bounds one line held in memory; a file with a longer line is left to
// quarantine.
const maxLine = 8 << 20

// ErrLineTooLong is returned for a file with a line over maxLine bytes.
var ErrLineTooLong = errors.New("line too long to clean")

// Script is a sed script limited to s/RE/TEXT/[g], /RE/d and /RE/,/RE/d.
type Script struct {
	cmds []command
}

type command struct {
	addr, end *regexp.Regexp // /addr/d, or the range /addr/,/end/d
	del       bool
	re        *regexp.Regexp // s command
	repl      []byte
	global    bool
}

// ParseScript compiles sed expressions, applied in order to every line.
func ParseScript(exprs []string) (*Script, error) {
	s := &Script{}

	for _, e := range exprs {
		c, err := parseExpr(e)
		if err != nil {
			return nil, fmt.Errorf("sed expression %q: %w", e, err)
		}

		s.cmds = append(s.cmds, c)
	}

	if len(s.cmds) == 0 {
		return nil, errors.New("no sed expression")
	}

	return s, nil
}

func parseExpr(expr string) (command, error) {
	var c command

	s := strings.TrimSpace(expr)

	switch {
	case strings.HasPrefix(s, "/"):
		pat, rest, err := readDelimited(s[1:])
		if err != nil {
			return c, err
		}

		if c.addr, err = compileBRE(pat); err != nil {
			return c, err
		}

		if strings.HasPrefix(rest, ",/") {
			if pat, rest, err = readDelimited(rest[2:]); err != nil {
				return c, err
			}

			if c.end, err = compileBRE(pat); err != nil {
				return c, err
			}
		}

		if strings.TrimSpace(rest) != "d" {
			return c, errors.New("only the d command may follow an address")
		}

		c.del = true

		return c, nil

	case strings.HasPrefix(s, "s/"):
		pat, rest, err := readDelimited(s[2:])
		if err != nil {
			return c, err
		}

		repl, flags, err := readDelimited(rest)
		if err != nil {
			return c, err
		}

		if strings.ContainsAny(repl, `\&`) {
			return c, errors.New("replacement text may not use backslash or &")
		}

		switch strings.TrimSpace(flags) {
		case "":
		case "g":
			c.global = true
		default:
			return c, fmt.Errorf("unsupported s flags %q", flags)
		}

		if c.re, err = compileBRE(pat); err != nil {
			return c, err
		}

		c.repl = []byte(repl)

		return c, nil
	}

	return c, errors.New("only s///, /RE/d and /RE/,/RE/d are supported")
}

// readDelimited returns the text up to the first unescaped "/" and what
// follows it. "\/" becomes "/"; every other escape is kept for the regex.
func readDelimited(s string) (text, rest string, err error) {
	var b strings.Builder

	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			if s[i+1] != '/' {
				b.WriteByte('\\')
			}

			b.WriteByte(s[i+1])
			i++

		case s[i] == '/':
			return b.String(), s[i+1:], nil

		default:
			b.WriteByte(s[i])
		}
	}

	return "", "", errors.New("unterminated expression")
}

func compileBRE(bre string) (*regexp.Regexp, error) {
	ere, err := breToERE(bre)
	if err != nil {
		return nil, err
	}

	// POSIX mode gives sed's leftmost-longest match.
	return regexp.CompilePOSIX(ere)
}

// breToERE rewrites a GNU sed basic regular expression as POSIX ERE. Syntax it
// cannot express faithfully is an error, so a rule is skipped, never half-applied.
func breToERE(bre string) (string, error) {
	var b strings.Builder

	// start is true where BRE treats "*" as a literal and "^" as an anchor.
	start := true

	for i := 0; i < len(bre); {
		c := bre[i]
		i++

		switch c {
		case '\\':
			if i >= len(bre) {
				return "", errors.New("trailing backslash")
			}

			n := bre[i]
			i++

			switch n {
			case '(', '|':
				b.WriteByte(n)
				start = true

				continue

			case ')', '+', '?':
				b.WriteByte(n)

			case '{':
				end := strings.Index(bre[i:], `\}`)
				if end < 0 || !intervalBody.MatchString(bre[i:i+end]) {
					return "", errors.New("bad interval")
				}

				b.WriteByte('{')
				b.WriteString(bre[i : i+end])
				b.WriteByte('}')
				i += end + 2

			case 'r':
				b.WriteByte('\r')

			case 't':
				b.WriteByte('\t')

			case '<', '>', '`', '\'':
				return "", fmt.Errorf("unsupported escape \\%c", n)

			default:
				if n >= '0' && n <= '9' || n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' {
					return "", fmt.Errorf("unsupported escape \\%c", n)
				}

				writeLiteral(&b, n)
			}

		case '.':
			b.WriteByte('.')

		case '*':
			if start {
				b.WriteString(`\*`)
			} else {
				b.WriteByte('*')
			}

		case '^':
			if !start {
				b.WriteString(`\^`)

				break
			}

			b.WriteByte('^')

			continue

		case '$':
			if rest := bre[i:]; rest == "" || strings.HasPrefix(rest, `\)`) || strings.HasPrefix(rest, `\|`) {
				b.WriteByte('$')
			} else {
				b.WriteString(`\$`)
			}

		case '[':
			n, err := writeBracket(&b, bre[i:])
			if err != nil {
				return "", err
			}

			i += n

		default:
			writeLiteral(&b, c)
		}

		start = false
	}

	return b.String(), nil
}

// intervalBody is what GNU sed accepts inside \{ \}: Go would read "{,2}" as text.
var intervalBody = regexp.MustCompile(`^[0-9]+(,[0-9]*)?$`)

func writeLiteral(b *strings.Builder, c byte) {
	if strings.IndexByte(`\.[]{}()*+?|^$`, c) >= 0 {
		b.WriteByte('\\')
	}

	b.WriteByte(c)
}

// writeBracket copies a bracket expression, whose body starts at s, and
// returns how many bytes it consumed. A backslash is a literal there, except
// for the \r and \t that GNU sed accepts.
func writeBracket(b *strings.Builder, s string) (int, error) {
	b.WriteByte('[')

	i := 0
	if i < len(s) && s[i] == '^' {
		b.WriteByte('^')
		i++
	}

	if i < len(s) && s[i] == ']' {
		b.WriteString(`\]`)
		i++
	}

	for ; i < len(s); i++ {
		switch c := s[i]; {
		case c == ']':
			b.WriteByte(']')

			return i + 1, nil

		case c == '[' && i+1 < len(s) && s[i+1] == ':':
			end := strings.Index(s[i+2:], ":]")
			if end < 0 {
				return 0, errors.New("unterminated character class")
			}

			b.WriteString(s[i : i+2+end+2])
			i += 2 + end + 1

		case c == '[' && i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '.'):
			return 0, errors.New("unsupported bracket expression")

		case c == '[':
			b.WriteString(`\[`)

		case c == '\\' && i+1 < len(s) && (s[i+1] == 'r' || s[i+1] == 't'):
			if s[i+1] == 'r' {
				b.WriteByte('\r')
			} else {
				b.WriteByte('\t')
			}

			i++

		case c == '\\' && i+1 < len(s) && strings.IndexByte("nafvdoxc", s[i+1]) >= 0:
			return 0, fmt.Errorf("unsupported \\%c in bracket expression", s[i+1])

		case c == '\\':
			b.WriteString(`\\`)

		default:
			b.WriteByte(c)
		}
	}

	return 0, errors.New("unterminated bracket expression")
}

// Apply streams r through the script into w and reports whether anything
// changed. Lines keep their line ending; a missing final newline stays missing.
func (s *Script) Apply(r io.Reader, w io.Writer) (changed bool, err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	bw := bufio.NewWriterSize(w, 64<<10)
	inRange := make([]bool, len(s.cmds))

	var buf []byte

	for {
		var (
			line  []byte
			hadNL bool
		)

		if line, hadNL, buf, err = readLine(br, buf); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return false, err
		}

		out, deleted, hit := s.run(line, inRange)
		changed = changed || hit

		if deleted {
			continue
		}

		if _, err := bw.Write(out); err != nil {
			return false, err
		}

		if hadNL {
			if err := bw.WriteByte('\n'); err != nil {
				return false, err
			}
		}
	}

	return changed, bw.Flush()
}

// run applies every command to one line, as one sed cycle.
func (s *Script) run(line []byte, inRange []bool) (out []byte, deleted, changed bool) {
	for i := range s.cmds {
		c := &s.cmds[i]

		if c.del {
			if c.selects(line, &inRange[i]) {
				return nil, true, true
			}

			continue
		}

		var next []byte

		if c.global {
			// ReplaceAllLiteral copies a line it does not change.
			if !c.re.Match(line) {
				continue
			}

			next = c.re.ReplaceAllLiteral(line, c.repl)
		} else if loc := c.re.FindIndex(line); loc != nil {
			next = append(append(append(make([]byte, 0, len(line)), line[:loc[0]]...), c.repl...), line[loc[1]:]...)
		} else {
			continue
		}

		if !bytes.Equal(next, line) {
			changed = true
		}

		line = next
	}

	return line, false, changed
}

// selects reports whether the line is addressed by a d command. The end of a
// range is looked for from the line after its start; a range never closed runs
// to the end of the file.
func (c *command) selects(line []byte, in *bool) bool {
	switch {
	case c.end == nil:
		return c.addr.Match(line)

	case *in:
		*in = !c.end.Match(line)

		return true

	case c.addr.Match(line):
		*in = true

		return true
	}

	return false
}

// readLine returns the next line without its newline, reusing buf.
func readLine(br *bufio.Reader, buf []byte) (line []byte, hadNL bool, kept []byte, err error) {
	buf = buf[:0]

	for {
		frag, err := br.ReadSlice('\n')
		buf = append(buf, frag...)

		if len(buf) > maxLine {
			return nil, false, buf, ErrLineTooLong
		}

		switch {
		case err == nil:
			return buf[:len(buf)-1], true, buf, nil

		case errors.Is(err, bufio.ErrBufferFull):
			continue

		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, false, buf, io.EOF
			}

			return buf, false, buf, nil

		default:
			return nil, false, buf, err
		}
	}
}
