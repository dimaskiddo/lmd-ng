package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// usageError is a mistake in how a command was typed: a bad flag, a wrong
// number of arguments, or flags that cannot go together.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

func failf(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

// markUsageErrors types the argument errors of c and its subcommands as
// usageError, so they need no matching on cobra's message text.
func markUsageErrors(c *cobra.Command) {
	if check := c.Args; check != nil {
		c.Args = func(cmd *cobra.Command, args []string) error {
			if err := check(cmd, args); err != nil {
				return usageError{err}
			}

			return nil
		}
	}

	for _, sub := range c.Commands() {
		markUsageErrors(sub)
	}
}

// unknownCommand reports whether err is cobra's refusal of a command name, and
// returns the name.
func unknownCommand(err error) (string, bool) {
	var name string

	if !strings.HasPrefix(err.Error(), "unknown command ") {
		return "", false
	}

	if _, scanErr := fmt.Sscanf(err.Error(), "unknown command %q", &name); scanErr != nil {
		return "", false
	}

	return name, true
}

// failureReport explains an error that no command reported itself, in the
// layout of the other reports. c is the command that failed.
func failureReport(c *cobra.Command, err error) status.Report {
	const sec = "Command"

	var (
		r     status.Report
		usage usageError
		path  = c.CommandPath()
	)

	// A usageError comes first: cobra words "takes no arguments" as an unknown command too.
	switch name, unknown := unknownCommand(err); {
	case errors.As(err, &usage):
		r.Fail(sec, path, "not run", err, usage.Error(), path+" --help")
		r.Finish("Not run: check how the command was typed")

	case unknown:
		fix := path + " --help"
		if near := c.SuggestionsFor(name); len(near) > 0 {
			fix = path + " " + near[0]
		}

		r.Fail(sec, path, "unknown command", err, fmt.Sprintf("There is no command %q.", name), fix)
		r.Finish("Unknown command")

	default:
		r.Fail(sec, path, "could not start", err, err.Error(), "")
		r.Finish("Could not start")
	}

	return r
}

// printFailure shows the failure report of c, as JSON when c was given --json.
func printFailure(c *cobra.Command, err error) {
	flag := func(name string) bool {
		f := c.Flags().Lookup(name)

		return f != nil && f.Value.String() == "true"
	}

	printReport(failureReport(c, err), flag("json"), status.Style{
		Color:   status.ColorWanted(os.Stdout, flag("no-color")),
		Verbose: flag("verbose"),
		Title:   "LMD-NG",
	})
}
