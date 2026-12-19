package status

import (
	"bytes"
	"strings"
	"testing"
)

func TestFinishTakesTheVerdictFromTheWorstItem(t *testing.T) {
	cases := []struct {
		name string
		sevs []Severity
		want Verdict
	}{
		{"nothing wrong", []Severity{Good, Note}, Succeeded},
		{"a warning", []Severity{Good, Warn}, Attention},
		{"a failure beats a warning", []Severity{Warn, Fail, Good}, Failed},
	}

	for _, tc := range cases {
		var r Report
		for _, sev := range tc.sevs {
			r.Add("Step", "item", "value", sev)
		}

		r.Finish("done")

		if r.Verdict != tc.want || r.Headline != "done" || r.Generated.IsZero() {
			t.Errorf("%s: got %q %q, want %q", tc.name, r.Verdict, r.Headline, tc.want)
		}
	}
}

func TestCommandVerdictsGetTheirOwnHeadMark(t *testing.T) {
	for verdict, mark := range map[Verdict]string{Succeeded: "✔", Attention: "!", Failed: "✖"} {
		var out bytes.Buffer

		WriteText(&out, Report{Verdict: verdict, Headline: "Headline"}, "v1", Style{Title: "LMD-NG upgrade"})

		if !strings.Contains(out.String(), mark+" Headline") || !strings.Contains(out.String(), "LMD-NG upgrade") {
			t.Errorf("%s: unexpected output:\n%s", verdict, out.String())
		}
	}
}

func TestSpinnerDoesNothingOffATerminal(t *testing.T) {
	var s *Spinner

	s.Set("text")
	s.Stop()

	if StartSpinner(nil, "x") != nil {
		t.Error("a spinner was started on a file that is not a terminal")
	}
}
