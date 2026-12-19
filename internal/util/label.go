package util

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// CutRunes cuts s to at most max bytes without splitting a UTF-8 rune.
func CutRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}

	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}

	return s[:cut]
}

// CleanLabel makes an untrusted name safe to log or show: control characters
// and invalid UTF-8 become '?', and the result is at most max bytes.
func CleanLabel(s string, max int) string {
	s = CutRunes(s, max)

	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return '?'
		}

		return r
	}, s)
}
