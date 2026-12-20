package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func failedRun(t *testing.T, args ...string) status.Report {
	t.Helper()

	root := &cobra.Command{Use: "lmd-ng", SilenceErrors: true, SilenceUsage: true}
	root.AddCommand(&cobra.Command{Use: "status", Args: cobra.NoArgs, Run: func(*cobra.Command, []string) {}})
	root.AddCommand(&cobra.Command{Use: "boom", RunE: func(*cobra.Command, []string) error { return errors.New("disk full") }})
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })
	markUsageErrors(root)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs(args)

	c, err := root.ExecuteC()
	if err == nil {
		t.Fatalf("lmd-ng %v succeeded, want a failure", args)
	}

	return failureReport(c, err)
}

func TestFailureReportSuggestsTheNearestCommand(t *testing.T) {
	r := failedRun(t, "stats")

	if r.Verdict != status.Failed || len(r.Items) != 1 {
		t.Fatalf("report = %+v", r)
	}

	if it := r.Items[0]; it.Value != "unknown command" || it.Fix != "lmd-ng status" {
		t.Errorf("item = %+v, want an unknown command with the fix 'lmd-ng status'", it)
	}
}

func TestFailureReportPointsAtHelpForABadArgumentOrFlag(t *testing.T) {
	for _, args := range [][]string{{"status", "extra"}, {"status", "--nope"}} {
		r := failedRun(t, args...)

		if it := r.Items[0]; it.Value != "not run" || it.Fix != "lmd-ng status --help" {
			t.Errorf("lmd-ng %v: item = %+v, want 'not run' with the fix 'lmd-ng status --help'", args, it)
		}
	}
}

func TestFailureReportKeepsTheMessageOfAnyOtherError(t *testing.T) {
	r := failedRun(t, "boom")

	if it := r.Items[0]; it.Value != "could not start" || it.Why != "disk full" {
		t.Errorf("item = %+v, want 'could not start' with the message", it)
	}
}

// rootFailure runs the real command tree with arguments that fail before any
// command runs, and returns the command cobra blamed and the error.
func rootFailure(t *testing.T, args ...string) (*cobra.Command, error) {
	t.Helper()

	root := newRootCmd()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs(args)

	c, err := root.ExecuteC()
	if err == nil {
		t.Fatalf("lmd-ng %v succeeded, want a failure", args)
	}

	return c, err
}

func TestMistypedCommandsOfTheRealTreeGetAReport(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		value, fix string
	}{
		{[]string{"scna"}, "unknown command", "lmd-ng scan"},
		{[]string{"zzzzzz"}, "unknown command", "lmd-ng --help"},
		{[]string{"version", "--nope"}, "not run", "lmd-ng version --help"},
		{[]string{"quarantine", "restore"}, "not run", "lmd-ng quarantine restore --help"},
		{[]string{"allow", "remove", "a", "b"}, "not run", "lmd-ng allow remove --help"},
	} {
		c, err := rootFailure(t, tc.args...)
		r := failureReport(c, err)

		if it := r.Items[0]; r.Verdict != status.Failed || it.Value != tc.value || it.Fix != tc.fix {
			t.Errorf("lmd-ng %v: verdict %q, item %+v; want %q with the fix %q", tc.args, r.Verdict, it, tc.value, tc.fix)
		}
	}
}

func TestUnknownCommandNameIsTakenFromTheError(t *testing.T) {
	if name, ok := unknownCommand(errors.New(`unknown command "scna" for "lmd-ng"`)); !ok || name != "scna" {
		t.Errorf("name = %q, ok = %v", name, ok)
	}

	for _, msg := range []string{"disk full", "unknown command", "unknown command scna"} {
		if name, ok := unknownCommand(errors.New(msg)); ok {
			t.Errorf("%q was taken for the unknown command %q", msg, name)
		}
	}
}

func TestPrintFailureWritesTheReportAsJSONWhenAsked(t *testing.T) {
	c, err := rootFailure(t, "version", "--json", "--nope")

	out := captureStdout(t, func() { printFailure(c, err) })

	var r status.Report
	if jerr := json.Unmarshal([]byte(out), &r); jerr != nil {
		t.Fatalf("printed no JSON report: %v\n%s", jerr, out)
	}

	if r.Verdict != status.Failed || len(r.Items) != 1 || r.Items[0].Value != "not run" {
		t.Errorf("report = %+v", r)
	}
}

func TestPrintFailureWritesTextByDefault(t *testing.T) {
	c, err := rootFailure(t, "scna")

	out := captureStdout(t, func() { printFailure(c, err) })

	if !strings.Contains(out, "LMD-NG") || !strings.Contains(out, `There is no command "scna"`) || !strings.Contains(out, "lmd-ng scan") {
		t.Errorf("output:\n%s", out)
	}
}
