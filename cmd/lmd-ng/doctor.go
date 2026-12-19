package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func doctorCmd() *cobra.Command {
	var asJSON, verbose, noColor, check, testNotify bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check the setup step by step and say how to fix what is wrong",
		Long: `Run everything 'status' checks, and then test the setup for real: write to the
folders LMD-NG uses, check the certificates, check disk space, scan a harmless
file through the database server, and (with --test-notify) send a test alert.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			doc := status.DoctorEnv{ConfigFile: cfgMgr.Viper.ConfigFileUsed(), ProbeScan: probeScan(cfg)}
			if doc.ConfigFile != "" {
				doc.ConfigPassword = config.PasswordSet(config.PasswordFile(doc.ConfigFile))
			}

			if testNotify {
				doc.SendTest = func(ctx context.Context) error {
					return notifier.FromConfig(&cfg.Notification).SendDetection(ctx, notifier.Detection{Test: true})
				}
			}

			report := status.Doctor(ctx, status.NewEnv(cfg), doc)

			printReport(report, asJSON, status.Style{
				Color:   status.ColorWanted(os.Stdout, noColor),
				Verbose: verbose,
				Title:   "LMD-NG Doctor",
				Footer:  "Fix the items above, then run 'lmd-ng doctor' again. 'lmd-ng config get' and 'lmd-ng config set' show and change settings without editing the file.",
				AllGood: "Nothing to fix.",
			})

			if check {
				os.Exit(report.ExitCode())
			}
		},
	}

	addReportFlags(cmd, &asJSON, &verbose, &noColor, &check)
	cmd.Flags().BoolVar(&testNotify, "test-notify", false, "Send a harmless test message to every configured alert channel")

	return cmd
}

// probeScan scans a small harmless file through the database server, to prove
// the whole path (certificates, socket, engines) works.
func probeScan(cfg *config.Config) func(ctx context.Context) (time.Duration, error) {
	return func(ctx context.Context) (time.Duration, error) {
		client, err := dbs.NewClient(cfg)
		if err != nil {
			return 0, err
		}
		defer client.Close()

		dir := cfg.ScanTempDir()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return 0, err
		}

		f, err := os.CreateTemp(dir, config.ScanTempPrefix+"doctor-*")
		if err != nil {
			return 0, err
		}

		defer os.Remove(f.Name())

		if _, err := fmt.Fprint(f, "LMD-NG doctor test file. Harmless."); err != nil {
			f.Close()
			return 0, err
		}

		if err := f.Close(); err != nil {
			return 0, err
		}

		start := time.Now()

		if _, err := client.ScanFile(ctx, f.Name()); err != nil {
			return 0, err
		}

		return time.Since(start), nil
	}
}
