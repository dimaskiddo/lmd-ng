package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// reportAnnotation marks a command whose result is the report on screen: its
// log lines go to the log file only.
const reportAnnotation = "report"

// outputFlags are the flags every report command shares with 'status'.
type outputFlags struct {
	asJSON, verbose, noColor bool
}

func (o *outputFlags) bind(cmd *cobra.Command) {
	addOutputFlags(cmd, &o.asJSON, &o.verbose, &o.noColor)
}

// reportCmd is a command whose result is a report on screen, with the output
// flags of 'status'. The caller sets RunE.
func reportCmd(use, short string, args cobra.PositionalArgs, out *outputFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:         use,
		Short:       short,
		Args:        args,
		Annotations: map[string]string{reportAnnotation: "true"},
	}

	out.bind(cmd)

	return cmd
}

// runReport runs work behind a spinner and prints what it collected in the
// layout of 'status'. A failed report makes the command fail.
func runReport(title string, o *outputFlags, work func(r *status.Report, sp *status.Spinner)) error {
	var sp *status.Spinner
	if !o.asJSON {
		sp = status.StartSpinner(os.Stderr, title+"...")
	}

	var r status.Report

	work(&r, sp)
	sp.Stop()

	if r.Headline == "" {
		r.Finish(title)
	}

	printReport(r, o.asJSON, status.Style{
		Color:   status.ColorWanted(os.Stdout, o.noColor),
		Verbose: o.verbose,
		Title:   title,
	})

	if r.Verdict == status.Failed {
		return errReported
	}

	return nil
}

// countOf writes a count with its noun: "1 file", "3 files".
func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}

	return fmt.Sprintf("%d %s", n, many)
}

// hintError is a failure with the step that fixes it, shown as a Fail item.
type hintError struct{ msg, fix string }

func (e hintError) Error() string { return e.msg }

func hint(msg, fix string) error { return hintError{msg, fix} }

// failErr adds err as a Fail item; a hintError supplies its own fix.
func failErr(r *status.Report, section, label, value string, err error) {
	var h hintError

	if errors.As(err, &h) {
		r.Fail(section, label, value, err, h.msg, h.fix)
		return
	}

	r.Fail(section, label, value, err, err.Error(), "")
}
