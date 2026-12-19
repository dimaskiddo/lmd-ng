package disinfect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const stockRule = "#!/usr/bin/env bash\n##\n# header\n##\nexport PATH=/sbin:/bin\n# $1 file path\nif [ -f \"$1\" ]; then\n\tsed -i -e 's/^<?php $.*==\"));?>//' \"$1\"\nfi\n"

func writeRule(t *testing.T, dir, name, body string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRuleName(t *testing.T) {
	for in, want := range map[string]string{
		"{HEX}php.inject.n1zb.577":     "php.inject.n1zb",
		"{MD5}php.brute.bf1lic.21562":  "php.brute.bf1lic",
		"{SHA256}js.inject.x.7":        "js.inject.x",
		"php.inject.n1zb":              "php.inject.n1zb",
		"{CAV}Php.Trojan.Foo-123.UNOF": "Php.Trojan.Foo-123.UNOF",
		"{YARA}rule.12":                "rule",
		"":                             "",
	} {
		if got := RuleName(in); got != want {
			t.Errorf("RuleName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadReadsStockRulesAndSkipsTheRest(t *testing.T) {
	dir := t.TempDir()

	writeRule(t, dir, "php.inject.n1zb", stockRule)
	writeRule(t, dir, "custom.my.rule", "sed -i 's/evil//g' \"$1\"\n")
	writeRule(t, dir, "uses.perl", "perl -pi -e 's/x//' \"$1\"\n")
	writeRule(t, dir, "uses.regex.flag", "sed -i -E -e 's/x+//' \"$1\"\n")
	writeRule(t, dir, "uses.double.quotes", "sed -i \"s/x//\" \"$1\"\n")
	writeRule(t, dir, "uses.backref", "sed -i -e 's/\\(x\\)/\\1/' \"$1\"\n")
	writeRule(t, dir, "huge", strings.Repeat("#", maxRuleSize+1))

	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}

	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}

	if r.Len() != 2 {
		t.Fatalf("loaded %d rules, want php.inject.n1zb and custom.my.rule", r.Len())
	}

	want := "huge uses.backref uses.double.quotes uses.perl uses.regex.flag"
	if got := strings.Join(r.Skipped(), " "); got != want {
		t.Fatalf("skipped = %q, want %q", got, want)
	}
}

func TestLoadMissingFolderMeansNoRules(t *testing.T) {
	r, err := Load(filepath.Join(t.TempDir(), "absent"))
	if err != nil || r.Len() != 0 || r.For([]string{"x"}) != nil {
		t.Fatalf("got %v, %v", r, err)
	}
}

func TestForPicksStockThenCustomOnceAndIgnoresPathTricks(t *testing.T) {
	dir := t.TempDir()

	writeRule(t, dir, "a.b", "sed -i 's/one/1/' \"$1\"\n")
	writeRule(t, dir, "custom.a.b", "sed -i 's/1/two/' \"$1\"\n")
	writeRule(t, dir, "other", "sed -i 's/zzz//' \"$1\"\n")

	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}

	s := r.For([]string{"{HEX}a.b.1", "{MD5}a.b.9", "{HEX}../../etc/passwd.1", "none"})
	if s == nil {
		t.Fatal("no script")
	}

	// Stock first, then custom, each once: one -> 1 -> two.
	if got, _ := apply2(t, s, "one\n"); got != "two\n" {
		t.Fatalf("got %q", got)
	}

	if r.For([]string{"{HEX}../other.1"}) != nil || r.For(nil) != nil {
		t.Fatal("a name is looked up, never used as a path")
	}
}

func apply2(t *testing.T, s *Script, in string) (string, bool) {
	t.Helper()

	var out strings.Builder

	changed, err := s.Apply(strings.NewReader(in), &out)
	if err != nil {
		t.Fatal(err)
	}

	return out.String(), changed
}

func TestShellSedExprs(t *testing.T) {
	ok := map[string][]string{
		` -i -e 'a' -e 'b' "$1"`:     {"a", "b"},
		` -i 's/x//' "$file"`:        {"s/x//"},
		` -i.bak -e 's/x//g' $1`:     {"s/x//g"},
		` -e 'one' "$1" > /dev/null`: {"one"},
	}

	for in, want := range ok {
		got, err := shellSedExprs(in)
		if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}

	for _, in := range []string{` -n -e 'p'`, ` -e "x"`, ` -e 'unterminated`, ` -e 's/a/b/'g "$1"`, ` 's/a/b/'x "$1"`, ` -f script`, ` "s/x//" "$1"`} {
		if _, err := shellSedExprs(in); err == nil {
			t.Errorf("%q should be rejected", in)
		}
	}
}
