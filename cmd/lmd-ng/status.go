package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func statusCmd() *cobra.Command {
	var asJSON, verbose, noColor, check bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show whether LMD-NG is protecting this machine, in plain words",
		Long: `Show whether LMD-NG is protecting this machine, what is wrong if not, and
the command that fixes it.

Exit code: 0 normally. With --check: 0 when all is well, 1 when something is
worth a look, 2 when protection is down or partial, 3 when the check itself
could not run.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			report := status.Collect(ctx, status.NewEnv(cfgMgr.GetConfig()))

			printReport(report, asJSON, status.Style{
				Color:   status.ColorWanted(os.Stdout, noColor),
				Verbose: verbose,
				Footer:  "Run 'lmd-ng doctor' to check the setup step by step.",
			})

			if check {
				os.Exit(report.ExitCode())
			}
		},
	}

	addReportFlags(cmd, &asJSON, &verbose, &noColor, &check)

	return cmd
}

func addReportFlags(cmd *cobra.Command, asJSON, verbose, noColor, check *bool) {
	addOutputFlags(cmd, asJSON, verbose, noColor)
	cmd.Flags().BoolVar(check, "check", false, "Exit 0 when healthy, 1 when something is worth a look, 2 when protection is down, 3 when the check could not run")
}

func addOutputFlags(cmd *cobra.Command, asJSON, verbose, noColor *bool) {
	cmd.Flags().BoolVar(asJSON, "json", false, "Print the report as JSON, for scripts")
	cmd.Flags().BoolVarP(verbose, "verbose", "v", false, "Include technical detail for each problem")
	cmd.Flags().BoolVar(noColor, "no-color", false, "Do not use colour (also off when NO_COLOR is set or output is piped)")
}

func printReport(report status.Report, asJSON bool, style status.Style) {
	if asJSON {
		if err := status.WriteJSON(os.Stdout, report); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(failCode)
		}

		return
	}

	status.WriteText(os.Stdout, report, fmt.Sprintf("%s~%s", version, commit), style)
}
