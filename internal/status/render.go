package status

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Style says how to draw the text report.
type Style struct {
	Color   bool
	Verbose bool
	Title   string // heading; "LMD-NG Status" when empty
	Footer  string // printed when something needs attention
	AllGood string // printed when nothing does
}

// ColorWanted reports whether out is a terminal that should get colour:
// not when NO_COLOR is set, and not when output is piped.
func ColorWanted(out *os.File, noColorFlag bool) bool {
	if noColorFlag || os.Getenv("NO_COLOR") != "" {
		return false
	}

	return isTerminal(out)
}

func isTerminal(out *os.File) bool {
	info, err := out.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}

	// /dev/null is a character device too, but not a terminal.
	if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(info, null) {
		return false
	}

	return true
}

func (s Style) paint(code, text string) string {
	if !s.Color {
		return text
	}

	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Style) mark(sev Severity) string {
	switch sev {
	case Good:
		return s.paint("32", "✔")
	case Warn:
		return s.paint("33", "!")
	case Fail:
		return s.paint("31", "✖")
	default:
		return s.paint("90", "·")
	}
}

// WriteText prints the report for people.
func WriteText(w io.Writer, r Report, version string, st Style) {
	title := st.Title
	if title == "" {
		title = "LMD-NG Status"
	}

	fmt.Fprintf(w, "%s\n\n", st.paint("1", title)+"  "+st.paint("90", version))

	headMark, headColor := "✔", "32"

	switch r.Verdict {
	case PartlyProtected, Attention:
		headMark, headColor = "!", "33"
	case NotProtected, Failed:
		headMark, headColor = "✖", "31"
	}

	fmt.Fprintf(w, "  %s\n\n", st.paint("1;"+headColor, headMark+" "+r.Headline))

	var attention []Item

	for _, it := range r.Items {
		if it.Severity == Warn || it.Severity == Fail {
			attention = append(attention, it)
		}
	}

	if len(attention) > 0 {
		fmt.Fprintln(w, st.paint("1", "Needs attention"))

		for _, it := range attention {
			fmt.Fprintf(w, "  %s %s: %s\n", st.mark(it.Severity), it.Label, it.Value)

			if it.Why != "" {
				fmt.Fprintf(w, "      %s\n", it.Why)
			}

			if it.Fix != "" {
				fmt.Fprintf(w, "      %s %s\n", st.paint("1", "What to do:"), it.Fix)
			}

			if st.Verbose && it.Detail != "" {
				fmt.Fprintf(w, "      %s\n", st.paint("90", "Technical detail: "+it.Detail))
			}
		}

		fmt.Fprintln(w)
	}

	width := 0
	for _, it := range r.Items {
		width = max(width, len(it.Label))
	}

	var section string

	for _, it := range r.Items {
		if it.Section != section {
			if section != "" {
				fmt.Fprintln(w)
			}

			section = it.Section
			fmt.Fprintln(w, st.paint("1", section))
		}

		fmt.Fprintf(w, "  %s %-*s  %s\n", st.mark(it.Severity), width, it.Label, it.Value)

		if st.Verbose && it.Detail != "" && it.Severity != Warn && it.Severity != Fail {
			fmt.Fprintf(w, "      %s\n", st.paint("90", it.Detail))
		}
	}

	switch {
	case len(attention) > 0 && st.Footer != "":
		fmt.Fprintf(w, "\n%s\n", st.paint("90", st.Footer))

	case len(attention) == 0 && st.AllGood != "":
		fmt.Fprintf(w, "\n%s\n", st.paint("90", st.AllGood))
	}
}

// WriteJSON prints the report for scripts.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	return enc.Encode(r)
}
