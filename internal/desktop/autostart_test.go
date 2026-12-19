package desktop

import (
	"strings"
	"testing"
)

func TestDesktopEntryQuotesWhatNeedsIt(t *testing.T) {
	got, err := desktopEntry("/opt/lmd ng/lmd-ng", []string{"desktop", "--socket", "/etc/lmd-ng/a b.sock", "--x", "50%"})
	if err != nil {
		t.Fatal(err)
	}

	want := `Exec="/opt/lmd ng/lmd-ng" desktop --socket "/etc/lmd-ng/a b.sock" --x 50%%` + "\n"
	if !strings.Contains(got, want) {
		t.Fatalf("entry:\n%s\nwant a line %q", got, want)
	}

	for _, key := range []string{"[Desktop Entry]", "Type=Application", "NoDisplay=true"} {
		if !strings.Contains(got, key) {
			t.Errorf("missing %q", key)
		}
	}
}

func TestDesktopEntryRefusesWordsItCannotHold(t *testing.T) {
	for _, bad := range []string{`/a"b`, `/a\b`, "/a$b", "/a`b", "/a\nb"} {
		if _, err := desktopEntry("/bin/x", []string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestLaunchAgentPlistEscapesArguments(t *testing.T) {
	got := launchAgentPlist("/Applications/LMD & NG/lmd-ng", []string{"desktop", "--socket", "/tmp/<a>.sock"})

	for _, want := range []string{
		"<string>/Applications/LMD &amp; NG/lmd-ng</string>",
		"<string>/tmp/&lt;a&gt;.sock</string>",
		"<key>RunAtLoad</key>",
		"<string>" + agentLabel + "</string>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("plist lacks %q:\n%s", want, got)
		}
	}
}
