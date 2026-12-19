package scanner

import (
	"bytes"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strings"
)

// webshellThreshold is the score at which a script counts as a web shell.
// ponytail: fixed at 10; make it a config value if operators need to tune it.
const webshellThreshold = 10

// maxGenericScore caps what size, entropy and escape signals add together, so
// they can only ever tip a script that already has real signals.
const maxGenericScore = 6

// wpat is a regex with a cheap literal check in front of it: the regex runs
// only when every group has at least one of its words in the file. Most files
// fail the check, which keeps scoring affordable on a large tree.
type wpat struct {
	re   *regexp.Regexp
	need [][]string
}

func (p wpat) match(low []byte) bool {
	for _, group := range p.need {
		found := false

		for _, w := range group {
			if bytes.Contains(low, []byte(w)) {
				found = true
				break
			}
		}

		if !found {
			return false
		}
	}

	return p.re.Match(low)
}

type wcombo struct {
	wpat
	points int
	// shell marks a script that takes request input straight into code
	// execution, as opposed to one that is merely obfuscated.
	shell bool
}

// wlang holds the patterns that score one scripting language. All patterns run
// on lower-cased content.
type wlang struct {
	name                 string
	decoder, sink, input wpat
	combos               []wcombo
	// sinkAndInput is awarded when the file has both a code-execution call
	// and request input, even if they are not in one statement.
	sinkAndInput int
}

func pat(re string, need ...[]string) wpat { return wpat{regexp.MustCompile(re), need} }

func rx(p string) *regexp.Regexp { return regexp.MustCompile(p) }

func words(w ...string) []string { return w }

const (
	phpDecoders = `base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|bzdecompress|strrev`
	phpRequest  = `\$_(?:get|post|request|cookie)`
)

var (
	phpDecoderWords = words("base64_decode", "gzinflate", "gzuncompress", "gzdecode", "str_rot13", "convert_uudecode", "hex2bin", "bzdecompress", "strrev")
	phpSinkWords    = words("eval", "assert", "create_function", "system", "passthru", "shell_exec", "popen", "proc_open", "pcntl_exec", "exec")
	phpRequestWords = words("$_get", "$_post", "$_request", "$_cookie")

	php = &wlang{
		name:    "PHP",
		decoder: pat(`\b(?:`+phpDecoders+`)\s*\(`, phpDecoderWords),
		sink:    pat(`\b(?:eval|assert|create_function|system|passthru|shell_exec|popen|proc_open|pcntl_exec|exec)\s*\(`, phpSinkWords),
		input:   pat(`\$_(?:get|post|request|cookie|server|files)\b|\$http_(?:get|post|cookie)_vars|php://input`, words("$_", "$http_", "php://input")),
		combos: []wcombo{
			{pat(`\b(?:eval|assert|create_function)\s*\(\s*@?\s*(?:(?:`+phpDecoders+`)\s*\(\s*)+`, words("eval", "assert", "create_function"), phpDecoderWords), 8, false},
			{pat(`(?:gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|bzdecompress)\s*\(\s*base64_decode\s*\(|base64_decode\s*\(\s*(?:str_rot13|strrev)\s*\(`, words("base64_decode")), 3, false},
			{pat(`\b(?:eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|create_function)\s*\(\s*@?\s*(?:(?:`+phpDecoders+`|stripslashes|urldecode|rawurldecode|trim)\s*\(\s*)*`+phpRequest, phpSinkWords, phpRequestWords), 10, true},
			{pat(phpRequest+`\s*\[[^\]]{1,40}\]\s*\(`, phpRequestWords), 10, true},
			{pat(`\$\w+\s*\(\s*`+phpRequest, phpRequestWords), 4, false},
			{pat(`preg_replace\s*\(\s*(?:'/[^']*/[a-z]*e[a-z]*'|"/[^"]*/[a-z]*e[a-z]*")`, words("preg_replace")), 6, false},
			{pat(`(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,80}(?:base64_decode|`+phpRequest+`)`, words("file_put_contents", "fwrite", "fputs"), words("base64_decode", "$_")), 4, false},
		},
	}

	jsp = &wlang{
		name:    "JSP",
		decoder: pat(`base64|decodebuffer`),
		sink:    pat(`runtime\.getruntime\(\)\.exec\s*\(|new\s+processbuilder|\.defineclass\s*\(|scriptengine|groovyshell`, words("exec", "processbuilder", "defineclass", "scriptengine", "groovyshell")),
		input:   pat(`request\.(?:getparameter|getheader|getinputstream|getreader)\b`, words("request.get")),
		combos: []wcombo{
			{pat(`\.exec\s*\(\s*(?:new\s+string\s*\(\s*)?request\.getparameter`, words("request.getparameter")), 10, true},
			{pat(`(?s)defineclass.*(?:base64|cipher\.getinstance)|(?:base64|cipher\.getinstance).*defineclass`, words("defineclass")), 8, true},
		},
		sinkAndInput: 6,
	}

	asp = &wlang{
		name:    "ASP",
		decoder: pat(`frombase64string`, words("frombase64string")),
		sink:    pat(`\beval\s*\(|\bexecute(?:global)?\b|assembly\.load\s*\(|process\.start\s*\(|processstartinfo|wscript\.shell|cmd\.exe|compileassemblyfromsource`, words("eval", "execute", "assembly.load", "process.start", "processstartinfo", "wscript.shell", "cmd.exe", "compileassembly")),
		input:   pat(`\brequest\s*(?:\.(?:form|querystring|item|params|cookies|servervariables))?\s*[\(\[]|\brequest\.(?:form|querystring|params|item)\b`, words("request")),
		combos: []wcombo{
			{pat(`\b(?:eval|execute|executeglobal)\s*\(?\s*request`, words("request")), 10, true},
			{pat(`assembly\.load\s*\(\s*(?:convert\.)?frombase64string\s*\(\s*request`, words("assembly.load")), 10, true},
			{pat(`(?s)assembly\.load.*(?:frombase64string|request)|(?:frombase64string|request).*assembly\.load`, words("assembly.load")), 8, true},
		},
		sinkAndInput: 6,
	}

	perl = &wlang{
		name:    "Perl",
		decoder: pat(`decode_base64|\bunpack\s*\(`, words("decode_base64", "unpack")),
		sink:    pat(`\b(?:system|exec|eval)\s*\(|\bqx\s*[\(\{/!|]`, words("system", "exec", "eval", "qx")),
		input:   pat(`\$env\{['"]?query_string|\$cgi->param|\bparam\s*\(|<stdin>|read\s*\(\s*stdin`, words("query_string", "param", "stdin")),
		combos: []wcombo{
			{pat(`\b(?:system|exec|eval)\s*\(?\s*(?:\$cgi->param|param)\s*\(`, words("param")), 10, true},
			{pat(`\beval\s*\(?\s*(?:decode_base64|unpack|pack)\s*\(`, words("eval")), 8, false},
		},
		sinkAndInput: 6,
	}

	python = &wlang{
		name:    "Python",
		decoder: pat(`b64decode|zlib\.decompress|marshal\.loads|bz2\.decompress|codecs\.decode|binascii\.unhexlify|decodebytes`, words("b64decode", "decompress", "marshal", "codecs", "unhexlify", "decodebytes")),
		sink:    pat(`\b(?:eval|exec)\s*\(|os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:popen|call|run|check_output|getoutput)\s*\(`, words("eval", "exec", "os.system", "os.popen", "subprocess")),
		input:   pat(`cgi\.fieldstorage|request\.(?:args|form|values|get_data|json|cookies)\b|os\.environ\[['"]query_string|self\.get_argument`, words("fieldstorage", "request.", "query_string", "get_argument")),
		combos: []wcombo{
			{pat(`\b(?:eval|exec)\s*\(\s*(?:\w+\.)?(?:decompress|b64decode|loads|decode)\s*\(`, words("eval", "exec")), 8, false},
			{pat(`decompress\s*\(\s*(?:\w+\.)?b64decode`, words("decompress")), 3, false},
			{pat(`\b(?:eval|exec|os\.system|os\.popen|subprocess\.\w+)\s*\(\s*(?:request\.\w+(?:\.get)?\s*[\(\[]|cgi\.fieldstorage)`, words("request.", "fieldstorage")), 10, true},
		},
		sinkAndInput: 6,
	}
)

var (
	// Encoders that ship unreadable code on purpose. Their marker sits in the
	// loader stub at the top, so a word further down proves nothing.
	commercialEncoder = rx(`ioncube|sg_load\s*\(|sourceguardian|@zend;|zend optimizer|zend guard`)

	aspPage = rx(`<%@\s*page[^%]*language\s*=\s*["']?(?:c#|vb|jscript)`)

	hexEscapes    = rx(`(?:\\x[0-9a-f]{2}){8,}`)
	chrChains     = rx(`(?:chr\(\s*\d+\s*\)\s*\.?\s*){8,}`)
	odd           = rx(`\$[o0_]{5,}\w*`)
	gotoLabels    = rx(`\bgoto\s+\w+\s*;`)
	quotedBlob    = rx(`['"]([a-z0-9+/=_\-]{200,})['"]`)
	shebangPython = rx(`^#!.*python`)
	shebangPerl   = rx(`^#!.*perl`)
)

// scriptCandidate is the cheap test run before any copy or regex: a known
// script extension, or a script marker somewhere in the file.
func scriptCandidate(content []byte, ext string) bool {
	if scriptExts[ext] {
		return true
	}

	return bytes.Contains(content, []byte("<?")) || bytes.Contains(content, []byte("<%")) || bytes.HasPrefix(content, []byte("#!"))
}

var scriptExts = map[string]bool{
	".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true, ".phar": true, ".inc": true,
	".jsp": true, ".jspx": true, ".jspf": true, ".jsw": true, ".jsv": true,
	".asp": true, ".aspx": true, ".ashx": true, ".asmx": true, ".ascx": true, ".asa": true, ".cer": true, ".cdx": true,
	".pl": true, ".pm": true, ".cgi": true, ".plx": true, ".py": true, ".pyw": true,
}

// trustedZoneScript is the narrower test used inside a trusted zone, where
// binaries carry "<?xml" and "<%" in their resources: a script by its name, or
// by what its first bytes say.
func trustedZoneScript(content []byte, ext string) bool {
	if scriptExts[ext] {
		return true
	}

	head := content[:min(len(content), 64)]

	return bytes.HasPrefix(head, []byte("#!")) || bytes.Contains(head, []byte("<?php")) || bytes.Contains(head, []byte("<%@"))
}

// detectLang picks the language a file is scored as, from its content first
// (PHP hides in any extension, such as an image) and its extension second.
func detectLang(low []byte, ext string) *wlang {
	head := low[:min(len(low), 256)]

	switch {
	case bytes.Contains(low, []byte("<?php")) || bytes.Contains(low, []byte("<?=")) || bytes.Contains(low, []byte(`language="php"`)):
		return php
	case shebangPython.Match(head):
		return python
	case shebangPerl.Match(head):
		return perl
	}

	switch ext {
	case ".jsp", ".jspx", ".jspf", ".jsw", ".jsv":
		return jsp
	case ".asp", ".aspx", ".ashx", ".asmx", ".ascx", ".asa", ".cer", ".cdx":
		return asp
	case ".pl", ".pm", ".cgi", ".plx":
		return perl
	case ".py", ".pyw":
		return python
	}

	// ASP.NET and classic ASP also open with "<%@", so they are told apart first.
	switch {
	case bytes.Contains(low, []byte(`runat="server"`)) || bytes.Contains(low, []byte("<%@ webhandler")) || bytes.Contains(low, []byte("<%@ language")) || aspPage.Match(low):
		return asp
	case bytes.Contains(low, []byte("<%@ page")) || bytes.Contains(low, []byte("<jsp:")):
		return jsp
	}

	return nil
}

// webshellScore rates how much a script looks like a web shell. It returns the
// signature name and score, or "" when the file stays under the threshold.
func webshellScore(content []byte, filePath string) (string, int) {
	if len(content) < 16 {
		return "", 0
	}

	ext := strings.ToLower(filepath.Ext(filePath))
	if !scriptCandidate(content, ext) {
		return "", 0
	}

	low := bytes.ToLower(content)

	lang := detectLang(low, ext)
	if lang == nil {
		return "", 0
	}

	encoded := commercialEncoder.Match(low[:min(len(low), 4096)])

	var score int

	hasSink, hasInput := lang.sink.match(low), lang.input.match(low)

	for _, present := range []bool{lang.decoder.match(low), hasSink, hasInput} {
		if present {
			score++
		}
	}

	if hasSink && hasInput {
		score += lang.sinkAndInput
	}

	shell := false

	for _, c := range lang.combos {
		if c.match(low) {
			score += c.points
			shell = shell || c.shell
		}
	}

	// Readable code that takes request input into an exec call is not what an
	// encoder produces, so the marker does not excuse it.
	if encoded && !shell {
		return "", 0
	}

	score += min(genericScore(low, lang == php), maxGenericScore)

	if score < webshellThreshold {
		return "", score
	}

	if shell {
		return "Score." + lang.name + ".WebShell", score
	}

	return "Score." + lang.name + ".Obfuscated", score
}

// genericScore adds up language-independent signs of packed code: very long
// unbroken runs, high-entropy string blobs and dense escapes.
func genericScore(low []byte, isPHP bool) int {
	score := 0

	run := longestRun(low)

	switch {
	case run >= 10000:
		score += 3
	case run >= 2000:
		score += 2
	}

	if run >= 200 {
		for _, m := range quotedBlob.FindAllSubmatchIndex(low, 4) {
			start := m[2]
			if start >= 7 && bytes.Equal(low[start-7:start], []byte("base64,")) {
				continue
			}

			if entropy(low[m[2]:m[3]]) >= 4.8 {
				score += 2
				break
			}
		}
	}

	if bytes.Contains(low, []byte(`\x`)) && len(hexEscapes.FindAllIndex(low, 3)) >= 3 {
		score += 2
	}

	if isPHP {
		if bytes.Contains(low, []byte("chr(")) && chrChains.Match(low) {
			score += 2
		}

		if len(odd.FindAllIndex(low, 6)) >= 6 || bytes.Count(low, []byte("goto ")) >= 15 && len(gotoLabels.FindAllIndex(low, 15)) >= 15 {
			score += 2
		}
	}

	return score
}

// longestRun is the length of the longest stretch without whitespace.
func longestRun(b []byte) int {
	best, run := 0, 0

	for _, c := range b {
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			run = 0
			continue
		}

		run++
		best = max(best, run)
	}

	return best
}

// entropy is the Shannon entropy of b in bits per byte.
func entropy(b []byte) float64 {
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}

	h := 0.0

	for _, n := range freq {
		if n > 0 {
			p := float64(n) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}

	return h
}

func webshellDetectionID(name string, score int) string {
	return fmt.Sprintf("webshell.%s.%d", strings.ToLower(strings.Split(name, ".")[1]), score)
}
