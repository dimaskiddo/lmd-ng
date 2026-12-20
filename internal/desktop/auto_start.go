package desktop

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

const (
	entryName  = "lmd-ng-desktop.desktop"
	agentLabel = "com.github.dimaskiddo.lmd-ng.desktop"
	runValue   = "LMD-NG Desktop"
)

// desktopEntry is the XDG autostart file that starts the agent at login.
func desktopEntry(exe string, args []string) (string, error) {
	words := make([]string, 0, len(args)+1)

	for _, w := range append([]string{exe}, args...) {
		q, err := execQuote(w)
		if err != nil {
			return "", err
		}

		words = append(words, q)
	}

	return "[Desktop Entry]\nType=Application\nName=LMD-NG alerts\nComment=Shows LMD-NG alerts as desktop popups\n" +
		"Exec=" + strings.Join(words, " ") + "\nNoDisplay=true\nTerminal=false\nX-GNOME-Autostart-enabled=true\n", nil
}

// execQuote quotes one word of a desktop entry's Exec line. Words holding
// characters the format escapes in a confusing way are refused instead.
func execQuote(w string) (string, error) {
	if strings.ContainsAny(w, "\"\\`$\n") {
		return "", fmt.Errorf("%q has characters an autostart entry cannot hold", w)
	}

	w = strings.ReplaceAll(w, "%", "%%")

	if strings.ContainsAny(w, " \t'<>~|&;*?#()") {
		return `"` + w + `"`, nil
	}

	return w, nil
}

// launchAgentPlist is the macOS launch agent that starts the agent at login.
func launchAgentPlist(exe string, args []string) string {
	var b bytes.Buffer

	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + agentLabel + `</string>
	<key>ProgramArguments</key>
	<array>
`)

	for _, w := range append([]string{exe}, args...) {
		b.WriteString("\t\t<string>")
		xml.EscapeText(&b, []byte(w))
		b.WriteString("</string>\n")
	}

	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`)

	return b.String()
}
