package webshell

import (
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
		{"a loader word does not excuse a decoder chain", "a.php", `<?php /* ioncube */ eval(gzinflate(base64_decode('` + blob[:80] + `')));`, "Score.PHP.Obfuscated"},
		{"aspx shell saved as .cer", "a.cer", `<%@ Page Language="C#" %><% System.Reflection.Assembly.Load(Convert.FromBase64String(Request.Form["k"])).CreateInstance("x"); %>`, "Score.ASP.WebShell"},
		{"aspx told apart from jsp by content", "page.txt", `<%@ Page Language="C#" %><% System.Reflection.Assembly.Load(Convert.FromBase64String(Request.Form["k"])).CreateInstance("x"); %>`, "Score.ASP.WebShell"},
		{"python request to exec", "a.py", "from flask import request\nimport os\nos.system(request.args['c'])\n", "Score.Python.WebShell"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, score := Score([]byte(tt.body), tt.path)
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
if(!extension_loaded('ionCube Loader')){$__ln='ioncube_loader_lin.so';if(function_exists('dl')){@dl($__ln);}return _il_exec();} ?>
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
			if got, score := Score([]byte(tt.body), tt.path); got != "" {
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
		if got, score := Score([]byte(body), "a.php"); got != "" || score >= Threshold {
			t.Errorf("%s alone scored %d (%q)", name, score, got)
		}
	}
}

func TestCandidateIsTheCheapPrecheck(t *testing.T) {
	tests := []struct {
		name, path, body string
		want             bool
	}{
		{"known extension", "A.PHP", "plain text", true},
		{"script marker under another name", "logo.jpg", "GIF89a<?php", true},
		{"shebang", "run", "#!/bin/sh", true},
		{"plain data", "notes.txt", "hello", false},
	}

	for _, tc := range tests {
		if got := Candidate([]byte(tc.body), tc.path); got != tc.want {
			t.Errorf("%s: Candidate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDetectionIDNeedsNoLanguageInTheName(t *testing.T) {
	for name, want := range map[string]string{
		"Score.PHP.WebShell": "webshell.php.12",
		"Score.Python":       "webshell.python.12",
		"x":                  "webshell.x.12",
	} {
		if got := DetectionID(name, 12); got != want {
			t.Errorf("DetectionID(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestTrustedZoneScript(t *testing.T) {
	tests := []struct {
		name, path, body string
		want             bool
	}{
		{"php extension", "a.PHP", "MZ binary", true},
		{"language extension", "shell.jsp", "anything", true},
		{"python extension", "x.py", "", true},
		{"shebang", "run", "#!/bin/sh\n", true},
		{"php tag under another name", "logo.png", "GIF89a<?php eval($x);", true},
		{"asp tag under another name", "page.bin", "<%@ page language=\"java\" %>", true},
		{"xml resource in a binary", "tool.dll", "MZ\x90\x00<?xml version=\"1.0\"?><%", false},
		{"plain data", "notes.txt", "hello world", false},
		{"marker past the head", "data.bin", strings.Repeat("a", 80) + "<?php", false},
		{"shebang not first", "data.bin", " #!/bin/sh", false},
	}

	for _, tc := range tests {
		if got := TrustedZoneScript([]byte(tc.body), tc.path); got != tc.want {
			t.Errorf("%s: TrustedZoneScript = %v, want %v", tc.name, got, tc.want)
		}
	}
}
