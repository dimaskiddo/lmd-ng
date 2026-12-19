package main

import (
	"errors"
	"io"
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
