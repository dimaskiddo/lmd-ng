package disinfect

import (
	"bytes"
	"errors"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// upstream holds the sed expressions of maldet's stock cleaner rules.
var upstream = map[string][]string{
	"base64.inject.unclassed": {
		`s/<?.*eval(base64_decode(.*?>//`,
		`s/<?php.*eval(base64_decode(.*?>//`,
		`s/eval(base64_decode([^;]*;//`,
	},
	"gzbase64.inject.unclassed": {
		`s/<?.*eval(gzinflate(base64_decode(.*?>//`,
		`s/<?php.*eval(gzinflate(base64_decode(.*?>//`,
		`s/eval(gzinflate(base64_decode(.*);//`,
	},
	"js.inject.VisitorTracker": {
		`/var visitortrackerin = setInterval(function(){/,/}\/\*visitorTracker\*\//d`,
		`/\/\*visitorTracker\*\//d`,
	},
	"js.inject.fakejquery02": {
		`/<script>var.*jquery.min.php?.*encodeURIComponent.*jquery.min.php.*document.getElementsByTagName.*window.location.search.match.*;}<\/script>/d`,
	},
	"php.brute.bf1lic": {
		`s/^<?php if(!isset($GLOBALS\[\"\\x.*; ?>//`,
	},
	"php.inject.n1zb": {
		`s/^<?php $.*=="));?>//`,
	},
	"php.malware.magentocore_ccskim": {
		`s/^$pw=\".*.=\"\\x.*.*\";$.*))));//`,
		`/^\$.*=\".*=\"\\.*=\"\\x.*))));\r$/d`,
		`/^foreach ($_GET.*insert.*base64_decode.*admin_user.*base64_decode.*substr_count(strtolower.*die(.*}.*\r/d`,
	},
}

func apply(t *testing.T, exprs []string, in string) (string, bool) {
	t.Helper()

	s, err := ParseScript(exprs)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	changed, err := s.Apply(strings.NewReader(in), &out)
	if err != nil {
		t.Fatal(err)
	}

	return out.String(), changed
}

func TestStockRulesRemoveTheInjection(t *testing.T) {
	cases := []struct {
		rule, in, want string
	}{
		{"base64.inject.unclassed", "<b>hi</b><?php eval(base64_decode(\"QUJD\")); ?>tail\n", "<b>hi</b>tail\n"},
		{"base64.inject.unclassed", "$x = 1; eval(base64_decode($y));\nkeep\n", "$x = 1; \nkeep\n"},
		{"gzbase64.inject.unclassed", "a<?php eval(gzinflate(base64_decode('x'))); ?>b\n", "ab\n"},
		{"js.inject.VisitorTracker", "keep1\nvar visitortrackerin = setInterval(function(){\nx();\n}/*visitorTracker*/\nkeep2\n", "keep1\nkeep2\n"},
		{"js.inject.VisitorTracker", "keep\n/*visitorTracker*/\n", "keep\n"},
		{"js.inject.fakejquery02", "<p>\n<script>var a=jquery.min.php?x;encodeURIComponent(1);jquery.min.php;document.getElementsByTagName(2);window.location.search.match(3);}</script>\n</p>\n", "<p>\n</p>\n"},
		{"php.brute.bf1lic", "<?php if(!isset($GLOBALS[\"\\x61\"])){evil();}; ?>\nclean\n", "\nclean\n"},
		{"php.inject.n1zb", "<?php $O00OO0='n1zb'; x==\"));?>\nrest\n", "\nrest\n"},
		{"php.malware.magentocore_ccskim", "$pw=\"abc.=\"\\x41\";$z))));\nok\n", "\nok\n"},
		{"php.malware.magentocore_ccskim", "$a=\"b=\"\\c=\"\\x41))));\r\nok\r\n", "ok\r\n"},
		{"php.malware.magentocore_ccskim", "foreach ($_GET as $k) insert base64_decode admin_user base64_decode substr_count(strtolower die(x) }\r\nok\n", "ok\n"},
	}

	for _, c := range cases {
		got, changed := apply(t, upstream[c.rule], c.in)
		if got != c.want {
			t.Errorf("%s:\n in  %q\n got %q\nwant %q", c.rule, c.in, got, c.want)
		}

		if !changed {
			t.Errorf("%s: change not reported for %q", c.rule, c.in)
		}
	}
}

func TestCleanFileIsReportedUnchanged(t *testing.T) {
	in := "<?php\necho 'hello';\n"

	for rule, exprs := range upstream {
		if got, changed := apply(t, exprs, in); changed || got != in {
			t.Errorf("%s changed a clean file: %q", rule, got)
		}
	}
}

func TestLineEndingsAndMissingFinalNewline(t *testing.T) {
	d := []string{`/drop/d`, `s/x//g`}

	if got, _ := apply(t, d, "a\r\ndrop\r\nxbx"); got != "a\r\nb" {
		t.Errorf("got %q", got)
	}

	if got, _ := apply(t, d, "a\n\n\nb\n"); got != "a\n\n\nb\n" {
		t.Errorf("blank lines changed: %q", got)
	}

	if got, _ := apply(t, d, "keep\ndrop"); got != "keep\n" {
		t.Errorf("got %q", got)
	}

	if got, _ := apply(t, d, ""); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestRangeDeleteSemantics(t *testing.T) {
	r := []string{`/start/,/end/d`}

	cases := map[string]string{
		"a\nstart\nb\nend\nc\n":          "a\nc\n",
		"a\nstart end\nb\n":              "a\n", // the end is looked for after the start line, so this runs to the file end
		"a\nstart\nb\n":                  "a\n",
		"start\nend\nstart\nx\nend\nz\n": "z\n",
		"end\nstart\nend\nend\n":         "end\nend\n",
	}

	for in, want := range cases {
		if got, _ := apply(t, r, in); got != want {
			t.Errorf("in %q: got %q want %q", in, got, want)
		}
	}
}

func TestSubstituteFirstVersusGlobalAndLongest(t *testing.T) {
	if got, _ := apply(t, []string{`s/a//`}, "banana\n"); got != "bnana\n" {
		t.Errorf("first only: %q", got)
	}

	if got, _ := apply(t, []string{`s/a//g`}, "banana\n"); got != "bnn\n" {
		t.Errorf("global: %q", got)
	}

	// Leftmost-longest, not leftmost-first.
	if got, _ := apply(t, []string{`s/a\|ab//`}, "abc\n"); got != "c\n" {
		t.Errorf("longest alternative: %q", got)
	}

	if got, _ := apply(t, []string{`s/x/-/`}, "axb\n"); got != "a-b\n" {
		t.Errorf("replacement text: %q", got)
	}

	// A later command sees the earlier one's output.
	if got, _ := apply(t, []string{`s/a//`, `/^b$/d`}, "ab\nb\n"); got != "" {
		t.Errorf("chained commands: %q", got)
	}
}

func TestBracketToERETranslation(t *testing.T) {
	match := func(bre, in string) bool {
		t.Helper()

		re, err := compileBRE(bre)
		if err != nil {
			t.Fatalf("%q: %v", bre, err)
		}

		return re.MatchString(in)
	}

	yes := [][2]string{
		{`a.c`, "abc"}, {`a*`, ""}, {`^*x`, "*x"}, {`\(ab\)*c`, "ababc"}, {`a\{2,3\}`, "aa"}, {`a\{2,\}`, "aaa"}, {`a\{2\}`, "aa"},
		{`a\+`, "aa"}, {`ab\?c`, "ac"}, {`a\|b`, "b"}, {`a+b`, "a+b"}, {`a?b`, "a?b"}, {`(a)`, "(a)"},
		{`{1}`, "{1}"}, {`a|b`, "a|b"}, {`a^b`, "a^b"}, {`a$b`, "a$b"}, {`^a$`, "a"}, {`\(^a\)`, "a"},
		{`\(a$\)`, "a"}, {`x\.y`, "x.y"}, {`x\*y`, "x*y"}, {`\[x\]`, "[x]"}, {`\\`, `\`}, {`\/`, "/"},
		{`[abc]`, "b"}, {`[^abc]`, "d"}, {`[]x]`, "]"}, {`[^]x]`, "y"}, {`[[:digit:]]\+`, "42"},
		{`[a\]`, `\`}, {`[[]`, "["}, {`a\r`, "a\r"}, {`\t`, "\t"}, {`[\t]`, "\t"}, {`\"`, `"`}, {`a-b`, "a-b"},
	}

	for _, c := range yes {
		if !match(c[0], c[1]) {
			t.Errorf("%q should match %q", c[0], c[1])
		}
	}

	no := [][2]string{
		{`a\{2\}`, "a"}, {`^a`, "ba"}, {`a$`, "ab"}, {`a+b`, "aab"}, {`a.c`, "ac"}, {`x\.y`, "xzy"},
		{`[^abc]`, "a"}, {`\(ab\)\{2\}`, "ab"},
	}

	for _, c := range no {
		if match(c[0], c[1]) {
			t.Errorf("%q should not match %q", c[0], c[1])
		}
	}
}

func TestUnsupportedSyntaxIsRejected(t *testing.T) {
	for _, e := range []string{
		`s|a|b|`, `y/a/b/`, `s/a/b/I`, `s/a/b/w x`, `/a/p`, `/a/I d`, `1d`, `$d`, `s/a/\1/`, `s/a/&&/`,
		`s/\w//`, `s/\bx//`, `s/\x41//`, `s/\n//`, `s/[[=a=]]//`, `s/[[.a.]]//`, `s/[\n]//`, `s/\(/x/`,
		`s/a\{x\}//`, `s/a/b`, `/a`, `s/\//`, ``, `s/\+//`, `s/[a//`,
		`s/\<a\>//`, "s/\\`a//", `s/a\'//`, `s/a\{,2\}//`, `s/a\{\}//`, `s/a\{1,x\}//`, `s/[\x41]//`, `s/[\d]//`,
	} {
		if _, err := ParseScript([]string{e}); err == nil {
			t.Errorf("%q should be rejected", e)
		}
	}
}

func TestLineTooLongIsRefusedNotTruncated(t *testing.T) {
	s, err := ParseScript([]string{`s/x//`})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	_, err = s.Apply(strings.NewReader(strings.Repeat("a", maxLine+1)), &out)
	if !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("err = %v", err)
	}
}

// TestMatchesGNUSed runs the stock rules through GNU sed and through Apply on
// random lines made of the rules' own fragments, and requires identical output.
func TestMatchesGNUSed(t *testing.T) {
	sed, err := exec.LookPath("sed")
	if err != nil {
		t.Skip("no sed in PATH")
	}

	if out, err := exec.Command(sed, "--version").CombinedOutput(); err != nil || !bytes.Contains(out, []byte("GNU sed")) {
		t.Skip("not GNU sed")
	}

	frags := []string{
		"<?php ", "<?", "?>", "eval(base64_decode(", "eval(gzinflate(base64_decode(", "$x", ";", "));", ")", "(", "\"",
		"var visitortrackerin = setInterval(function(){", "}/*visitorTracker*/", "/*visitorTracker*/", "x();",
		"<script>var ", "jquery.min.php?", "encodeURIComponent", "jquery.min.php", "document.getElementsByTagName",
		"window.location.search.match", ";}</script>", "if(!isset($GLOBALS[\"\\x", "\\x41", "; ?>", "=\"", "$pw=\"", ".=\"",
		"\";$", "))));", "$a=\"b=\"\\c=\"\\x41", "foreach ($_GET", " insert ", "base64_decode", "admin_user", "substr_count(strtolower",
		"die(", "}", "\r", "n1zb", "==\"", "plain text ", "é", "  ", "'",
	}

	dir := t.TempDir()
	rng := rand.New(rand.NewSource(7))

	for rule, exprs := range upstream {
		s, err := ParseScript(exprs)
		if err != nil {
			t.Fatal(err)
		}

		for range 40 {
			var in strings.Builder

			for range 1 + rng.Intn(12) {
				for range 1 + rng.Intn(9) {
					in.WriteString(frags[rng.Intn(len(frags))])
				}

				if rng.Intn(20) != 0 {
					in.WriteByte('\n')
				}
			}

			path := filepath.Join(dir, "in")
			if err := os.WriteFile(path, []byte(in.String()), 0o600); err != nil {
				t.Fatal(err)
			}

			args := []string{}
			for _, e := range exprs {
				args = append(args, "-e", e)
			}

			want, err := exec.Command(sed, append(args, path)...).Output()
			if err != nil {
				t.Fatalf("sed failed on %q: %v", in.String(), err)
			}

			var got bytes.Buffer
			if _, err := s.Apply(strings.NewReader(in.String()), &got); err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("%s differs from GNU sed\n in   %q\n sed  %q\n here %q", rule, in.String(), want, got.Bytes())
			}
		}
	}
}
