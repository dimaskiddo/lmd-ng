package util

import (
	"strings"
	"testing"
)

func TestCutRunesKeepsRunesWhole(t *testing.T) {
	if got := CutRunes("héllo", 2); got != "h" {
		t.Errorf("got %q, want the rune that would be split dropped", got)
	}

	if got := CutRunes("short", 100); got != "short" {
		t.Errorf("got %q", got)
	}
}

func TestCleanLabelNeutralisesControlCharsAndLength(t *testing.T) {
	got := CleanLabel("a\nb\x1b[31m\xffc", 64)
	if strings.ContainsAny(got, "\n\x1b") || strings.IndexByte(got, 0xff) >= 0 || got != "a?b?[31m?c" {
		t.Errorf("got %q", got)
	}

	if got := CleanLabel(strings.Repeat("x", 5000), 512); len(got) != 512 {
		t.Errorf("length %d, want 512", len(got))
	}
}
