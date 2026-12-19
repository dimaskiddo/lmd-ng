package util

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// PathMatcher matches paths against glob patterns. "*" and "?" stay inside one
// path element, and "**" spans any number of elements, so "**/.wine/**" matches
// every path that has a ".wine" directory in it. A pattern must be absolute or
// start with "**": a relative one would silently never match a full path.
type PathMatcher struct {
	re *regexp.Regexp
}

// NewPathMatcher compiles patterns. A matcher without patterns matches nothing.
func NewPathMatcher(patterns []string) (*PathMatcher, error) {
	if len(patterns) == 0 {
		return &PathMatcher{}, nil
	}

	alternatives := make([]string, len(patterns))

	for i, p := range patterns {
		p = filepath.ToSlash(strings.TrimSpace(p))
		if len(p) > 1 {
			p = strings.TrimRight(p, "/")
		}

		if !absoluteGlob(p) {
			return nil, fmt.Errorf("invalid path pattern %q: it must start with / (or a drive letter) or **", p)
		}

		alternatives[i] = "(?:^" + globToRegexp(p) + "$)"
	}

	prefix := ""
	if runtime.GOOS == "windows" {
		prefix = "(?i)"
	}

	re, err := regexp.Compile(prefix + strings.Join(alternatives, "|"))
	if err != nil {
		return nil, fmt.Errorf("invalid path patterns: %w", err)
	}

	return &PathMatcher{re: re}, nil
}

// absoluteGlob reports whether a slash-separated pattern is rooted.
func absoluteGlob(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "**") {
		return true
	}

	return len(p) >= 3 && p[1] == ':' && p[2] == '/' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

// Match reports whether path matches any pattern. A nil matcher matches nothing.
func (m *PathMatcher) Match(path string) bool {
	if m == nil || m.re == nil {
		return false
	}

	return m.re.MatchString(filepath.ToSlash(filepath.Clean(path)))
}

// globToRegexp translates a slash-separated glob into an unanchored expression.
func globToRegexp(pattern string) string {
	var b strings.Builder

	for i := 0; i < len(pattern); {
		switch {
		case strings.HasPrefix(pattern[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 3

		case pattern[i:] == "/**":
			b.WriteString("(?:/.*)?")
			i += 3

		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i += 2

		case pattern[i] == '*':
			b.WriteString("[^/]*")
			i++

		case pattern[i] == '?':
			b.WriteString("[^/]")
			i++

		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
			i++
		}
	}

	return b.String()
}
