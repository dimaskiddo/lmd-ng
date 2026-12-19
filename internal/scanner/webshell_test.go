package scanner

import (
	"bytes"
	"context"
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

func randomBlob(n int) string {
	r := rand.New(rand.NewSource(1))
	raw := make([]byte, n)
	r.Read(raw)

	return base64.StdEncoding.EncodeToString(raw)
}

func TestWebshellScoreCatchesShells(t *testing.T) {
	blob := randomBlob(600)

	tests := []struct {
		name, path, body, want string
	}{
		{"php one-liner", "a.php", `<?php @eval($_POST['x']); ?>`, "Score.PHP.WebShell"},
		{"php assert", "a.php", `<?php assert($_REQUEST["c"]);`, "Score.PHP.WebShell"},
		{"php dynamic call from input", "a.php", `<?php $_POST['f']($_POST['a']);`, "Score.PHP.WebShell"},
		{"php decoder chain in eval", "a.php", `<?php eval(gzinflate(base64_decode('` + blob[:80] + `')));`, "Score.PHP.Obfuscated"},
		{"php decoded input", "a.php", `<?php eval(base64_decode($_POST['z']));`, "Score.PHP.WebShell"},
		{"php hidden behind an image header", "logo.jpg", "GIF89a\x01\x00\x01\x00<?php system($_GET['c']); ?>", "Score.PHP.WebShell"},
		{"jsp command", "a.jsp", `<% Process p = Runtime.getRuntime().exec(request.getParameter("c")); %>`, "Score.JSP.WebShell"},
		{"jsp memory shell", "a.jsp", `<%@ page import="java.util.*" %><% byte[] b = new sun.misc.BASE64Decoder().decodeBuffer(request.getParameter("p")); Class c = new U(this.getClass().getClassLoader()).defineClass(b); %>`, "Score.JSP.WebShell"},
		{"aspx assembly load", "a.aspx", `<%@ Page Language="C#" %><% System.Reflection.Assembly.Load(Convert.FromBase64String(Request.Form["k"])).CreateInstance("x"); %>`, "Score.ASP.WebShell"},
		{"asp eval request", "a.asp", `<%eval request("c")%>`, "Score.ASP.WebShell"},
		{"perl cgi", "a.cgi", "#!/usr/bin/perl\nuse CGI; my $q = CGI->new; print `" + `system($cgi->param("c"));` + "`;\n", "Score.Perl.WebShell"},
		{"python packed exec", "a.py", `exec(zlib.decompress(base64.b64decode("` + blob[:120] + `")))`, "Score.Python.Obfuscated"},
		{"a loader word does not excuse a shell", "a.php", "<?php // ionCube\n@eval($_POST['x']);", "Score.PHP.WebShell"},
		{"aspx shell saved as .cer", "a.cer", `<%@ Page Language="C#" %><% System.Reflection.Assembly.Load(Convert.FromBase64String(Request.Form["k"])).CreateInstance("x"); %>`, "Score.ASP.WebShell"},
		{"aspx told apart from jsp by content", "page.txt", `<%@ Page Language="C#" %><% System.Reflection.Assembly.Load(Convert.FromBase64String(Request.Form["k"])).CreateInstance("x"); %>`, "Score.ASP.WebShell"},
		{"python request to exec", "a.py", "from flask import request\nimport os\nos.system(request.args['c'])\n", "Score.Python.WebShell"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, score := webshellScore([]byte(tt.body), tt.path)
			if got != tt.want {
				t.Fatalf("got %q (score %d), want %q", got, score, tt.want)
			}
		})
	}
}

func TestWebshellScoreLeavesOrdinaryCodeAlone(t *testing.T) {
	blob := randomBlob(900)

	tests := []struct{ name, path, body string }{
		{"wordpress style php", "functions.php", `<?php
add_action('init', function () {
	if (isset($_POST['nonce']) && wp_verify_nonce($_POST['nonce'], 'save')) {
		update_option('x', sanitize_text_field($_POST['x']));
	}
});
$data = json_decode(base64_decode(get_option('blob')), true);
exec('/usr/bin/convert ' . escapeshellarg($file));
`},
		{"inline image data", "tpl.php", `<?php ?><img src="data:image/png;base64,` + blob + `"><?php echo base64_decode($x); eval_cache($y);`},
		{"ioncube encoded", "enc.php", `<?php //0046a
if(!extension_loaded('ionCube Loader')){ eval(base64_decode('` + blob[:60] + `')); } ?>
` + blob},
		{"minified benign line", "min.php", "<?php echo '" + strings.Repeat("a", 3000) + "'; ?>"},
		{"python base64 for data", "tool.py", "import base64\nraw = base64.b64decode(open('k.txt').read())\nprint(len(raw))\n"},
		{"python app with both words", "app.py", "from flask import request\nresult = eval_safe(request.args['q'])\nimport subprocess\nsubprocess.run(['ls'])\n"},
		{"plain perl", "tool.pl", "#!/usr/bin/perl\nuse strict;\nprint \"hello\\n\";\n"},
		{"plain jsp", "index.jsp", `<%@ page language="java" %><html><body><%= new java.util.Date() %></body></html>`},
		{"not a script", "readme.txt", "eval($_POST['x']); system($_GET['c']);"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, score := webshellScore([]byte(tt.body), tt.path); got != "" {
				t.Fatalf("flagged as %q (score %d)", got, score)
			}
		})
	}
}

func TestWebshellOneWeakSignalNeverReachesTheThreshold(t *testing.T) {
	for name, body := range map[string]string{
		"decoder":     `<?php $x = base64_decode($y);`,
		"sink":        `<?php exec($cmd);`,
		"input":       `<?php $a = $_POST['a'];`,
		"long run":    "<?php $a = '" + strings.Repeat("x", 20000) + "';",
		"blob":        `<?php $a = '` + randomBlob(900) + `';`,
		"hex escapes": `<?php $a = "\x41\x42\x43\x44\x45\x46\x47\x48 \x41\x42\x43\x44\x45\x46\x47\x48 \x41\x42\x43\x44\x45\x46\x47\x48";`,
	} {
		if got, score := webshellScore([]byte(body), "a.php"); got != "" || score >= webshellThreshold {
			t.Errorf("%s alone scored %d (%q)", name, score, got)
		}
	}
}

func TestWebshellHeuristicRunsOnlyWhenEnabledAndStaysHeuristic(t *testing.T) {
	f := newEngineFixture(t, nil)

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	shell := []byte(`<?php eval($_POST['x']);`)

	res, _ := e.ScanHeuristics(context.Background(), bytes.NewReader(shell), "/srv/a.php")
	if len(res) != 0 {
		t.Fatalf("scoring must stay off unless enabled_heuristics has webshell: %+v", res)
	}

	f.cfg.Scanner.EnabledHeuristics = []string{"webshell"}
	f.cfg.Scanner.HexDepth = 4096

	res, err = e.ScanHeuristics(context.Background(), bytes.NewReader(shell), "/srv/a.php")
	if err != nil || len(res) != 1 || res[0].SignatureType != "WEBSHELL" || res[0].SignatureName != "Score.PHP.WebShell" {
		t.Fatalf("webshell hit: %+v err=%v", res, err)
	}

	if TierOf("WEBSHELL") != TierHeuristic {
		t.Fatal("a score is a guess: it must stay alert-only")
	}

	if !strings.HasPrefix(res[0].DetectionID, "webshell.php.") {
		t.Fatalf("detection id = %q", res[0].DetectionID)
	}
}

func TestTrustedZoneStillScoresScriptsButNotBinaries(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.cfg.Scanner.EnabledHeuristics = []string{"webshell"}
	f.cfg.Scanner.HexDepth = 4096

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx := withTrustedZone(context.Background())
	shell := []byte(`<?php eval($_POST['x']);`)

	if res, _ := e.ScanHeuristics(ctx, bytes.NewReader(shell), "/home/dev/Games/save.php"); len(res) != 1 {
		t.Errorf("a web shell inside a trusted zone was not scored: %+v", res)
	}

	// A binary that merely carries script markers in its resources.
	binary := append(append([]byte("MZ"), bytes.Repeat([]byte{0x90}, 128)...), append([]byte("<?xml "), shell...)...)

	if res, _ := e.ScanHeuristics(ctx, bytes.NewReader(binary), "/home/dev/Games/game.exe"); len(res) != 0 {
		t.Errorf("a binary in a trusted zone was scored: %+v", res)
	}
}
