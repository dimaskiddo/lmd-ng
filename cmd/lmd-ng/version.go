package main

import (
	"runtime"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

var (
	version = "dev"
	commit  = "none"
)

func versionCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("version", "LMD-NG Print Version Number", cobra.NoArgs, &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Version", &out, func(r *status.Report, _ *status.Spinner) {
			const sec = "Build"

			r.Add(sec, "Version", version, status.Good)
			r.Add(sec, "Commit", commit, status.Note)
			r.Add(sec, "Go", runtime.Version(), status.Note)
			r.Add(sec, "Platform", runtime.GOOS+"/"+runtime.GOARCH, status.Note)
			r.Add(sec, "Author", "Dimas Restu H", status.Note)

			r.Finish("Linux Malware Detect Next Generation (LMD-NG) v" + version)
		})
	}

	return cmd
}
