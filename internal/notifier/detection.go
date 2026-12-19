package notifier

import (
	"fmt"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// maxField bounds any value taken from a file name, so a message stays inside
// the size limits of every channel (Telegram 4096 characters, Discord 1024 per
// field) however long or hostile the name is.
const maxField = 1000

// label makes a file-derived value safe to show: no control characters, bounded.
func label(s string) string { return util.CleanLabel(s, maxField) }

// Detection describes one detection to report.
type Detection struct {
	FilePath    string
	Signature   string
	Quarantined bool
	// Cleaned is set when the injected code was removed from the file, which was
	// then checked again. The infected original is kept in quarantine.
	Cleaned bool
	// Heuristic is set when only pattern-based rules matched. Those can be
	// false alarms, so the message says so and no one is told to panic.
	Heuristic bool
	// Entry is the path inside FilePath when FilePath is an archive.
	Entry string
	// Burst, when set, marks an unusual-document-changes notice instead of a
	// detection: "content" (files no longer match their type) or "rename".
	// FilePath is then the folder, Count the files and Samples a few names.
	Burst string
	// Test marks the message sent by `lmd-ng doctor --test-notify`.
	Test bool
	// Count above 0 marks a summary of that many grouped detections.
	Count int
	// Samples lists a few of the grouped file paths.
	Samples []string
}

// Field is one labelled line of a notification.
type Field struct{ Label, Value string }

type tone int

const (
	toneRemoved tone = iota // handled: the file is in quarantine or was cleaned
	toneThreat              // known malware left in place
	toneReview              // pattern match, nothing changed
)

func (d Detection) tone() tone {
	switch {
	case d.Burst != "":
		return toneReview

	case d.Test:
		return toneRemoved
	case d.Count > 0:
		return toneReview
	case d.Quarantined || d.Cleaned:
		return toneRemoved
	case d.Heuristic:
		return toneReview
	default:
		return toneThreat
	}
}

// Title is the short headline of the notification.
func (d Detection) Title() string {
	if d.Burst != "" {
		return "LMD-NG: Unusual Document Changes"
	}

	if d.Test {
		return "LMD-NG: Test Message"
	}

	if d.Count > 0 {
		if d.Count == 1 {
			return "LMD-NG: 1 More File Needs Attention"
		}

		return fmt.Sprintf("LMD-NG: %d More Files Need Attention", d.Count)
	}

	switch d.tone() {
	case toneRemoved:
		if d.Cleaned {
			return "LMD-NG: Threat Cleaned"
		}

		return "LMD-NG: Threat Removed"
	case toneReview:
		return "LMD-NG: Review Suggested"
	default:
		return "LMD-NG: Threat Found"
	}
}

// Summary explains what happened in plain words.
func (d Detection) Summary(host string) string {
	if d.Burst == "rename" {
		return fmt.Sprintf("Many documents on %s were renamed with the same new ending (for example report.docx became report.docx.locked). "+
			"This can be a backup or sync tool, but ransomware does it too. Nothing was changed.", host)
	}

	if d.Burst != "" {
		return fmt.Sprintf("Some of your documents on %s changed in an unusual way: their contents no longer match their file type "+
			"(for example, a .jpg that is no longer an image). This often happens with encryption tools or backups too. Nothing was changed.", host)
	}

	if d.Test {
		return fmt.Sprintf("This is a test from LMD-NG on %s. If you can read it, alerts reach you.", host)
	}

	if d.Count > 0 {
		if d.Count == 1 {
			return fmt.Sprintf("1 more file was reported on %s in the last minute. It is listed in the LMD-NG log and shown below.", host)
		}

		return fmt.Sprintf("%d more files were reported on %s in the last minute. They are listed in the LMD-NG log; the first few are shown below.", d.Count, host)
	}

	switch d.tone() {
	case toneRemoved:
		if d.Cleaned {
			return fmt.Sprintf("A file on %s was infected. The injected code was removed and the file was checked again.", host)
		}

		if d.Heuristic {
			return fmt.Sprintf("A file matching a pattern-based rule was moved to quarantine on %s. This can be a false alarm.", host)
		}

		return fmt.Sprintf("A malicious file was found on %s and moved to quarantine.", host)

	case toneReview:
		return fmt.Sprintf("A file on %s matches a pattern-based rule. This can be a false alarm. Nothing was changed.", host)

	default:
		return fmt.Sprintf("A known-malicious file was found on %s and left in place (quarantine is off or failed).", host)
	}
}

// Advice says what to do next.
func (d Detection) Advice() string { return util.CutRunes(d.advice(), maxField) }

func (d Detection) advice() string {
	path := label(d.FilePath)

	if d.Burst != "" {
		return "If you did not expect this, check what ran under " + path +
			". If it is normal, stop checking that folder with: lmd-ng allow burst " + shellQuote(strings.TrimRight(path, "/")+"/**")
	}

	if d.Test {
		return "Nothing else to do."
	}

	if d.Count > 0 {
		return "Quarantined files are listed by: lmd-ng quarantine list. The LMD-NG log lists every one."
	}

	switch d.tone() {
	case toneRemoved:
		if d.Cleaned {
			return "The infected original is kept in quarantine. To review it, run: lmd-ng quarantine list"
		}

		if d.Heuristic {
			return "If it is safe, restore it with: lmd-ng quarantine restore <id> --allow (ids: lmd-ng quarantine list)"
		}

		return "It is stored safely. To review it, run: lmd-ng quarantine list"

	case toneReview:
		return "If you trust this file, run: lmd-ng allow file " + shellQuote(path)

	default:
		return "Check the LMD-NG log, and consider running: lmd-ng quarantine add " + shellQuote(path)
	}
}

// Fields lists the details to show, in order. Values are cleaned and bounded
// here; each backend still escapes them for its own format.
func (d Detection) Fields() []Field {
	if d.Burst != "" {
		return []Field{{"Folder", label(d.FilePath)}, {"Files changed", fmt.Sprint(d.Count)}, {"Examples", label(strings.Join(d.Samples, ", "))}}
	}

	if d.Test {
		return nil
	}

	if d.Count > 0 {
		names := make([]string, len(d.Samples))
		for i, s := range d.Samples {
			names[i] = util.CleanLabel(s, maxField/maxSamples)
		}

		return []Field{{"Files", strings.Join(names, "\n")}}
	}

	fields := []Field{{"File", label(d.FilePath)}}

	if d.Entry != "" {
		fields = append(fields, Field{"Inside archive", label(d.Entry)})
	}

	return append(fields, Field{"Detected as", util.CleanLabel(d.Signature, maxField/5)})
}

// shellQuote quotes s for display as a command argument.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+=:@%,", r))
	}) < 0 {
		return s
	}

	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
