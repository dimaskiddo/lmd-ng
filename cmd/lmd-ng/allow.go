package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

func allowCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "allow",
		Short: "Tell LMD-NG to leave a file or signature alone",
		Long: `Manage what LMD-NG leaves alone, for example after a false alarm.

An allowed file is recognised by its content, so it stays allowed if it moves,
and stops being allowed if it changes.`,
	}

	cmd.AddCommand(allowFileCmd(), allowSignatureCmd(), allowBurstCmd(), allowListCmd(), allowRemoveCmd())

	return cmd
}

func allowFileCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:   "file <path>",
		Short: "Never report or quarantine this exact file",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cfgMgr.GetConfig()

			path, err := filepath.Abs(args[0])
			if err != nil {
				failf("Could not use %s: %v", args[0], err)
			}

			if !yes {
				sig, err := knownMalwareMatch(cfg, path)

				switch {
				case sig != "":
					failf("This file matches a known-malware signature (%s).\n"+
						"Allowing it means LMD-NG will never report or quarantine this exact file.\n"+
						"If you are sure it is safe, run the command again with --yes.", sig)

				case err != nil:
					failf("Could not check this file against the known-malware signatures (%v).\n"+
						"If you are sure it is safe, run the command again with --yes.", err)
				}
			}

			updateAllowlist(cfg, func(d *allowlist.Data) string {
				entry, err := d.AddFile(path)
				if err != nil {
					failf("Could not allow %s: %v", path, err)
				}

				return fmt.Sprintf("Allowed %s (id %s). LMD-NG will leave this exact file alone, wherever it is.", entry.Path, entry.ID)
			})
		},
	}

	cmd.Flags().BoolVar(&yes, "yes", false, "Allow the file even if it matches a known-malware signature")

	return cmd
}

func allowSignatureCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:   "signature <name-pattern>",
		Short: "Never report detections with this signature name (* works as a wildcard)",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			if strings.Trim(args[0], "*?") == "" && !yes {
				failf("%q matches every signature, which would turn all detections off.\nIf that is really what you want, run the command again with --yes.", args[0])
			}

			updateAllowlist(cfgMgr.GetConfig(), func(d *allowlist.Data) string {
				if err := d.AddSignature(args[0]); err != nil {
					failf("%v", err)
				}

				return fmt.Sprintf("Allowed signature %q. Files matching it will no longer be reported.", args[0])
			})
		},
	}

	cmd.Flags().BoolVar(&yes, "yes", false, "Allow a pattern that matches every signature")

	return cmd
}

func allowBurstCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "burst <path-pattern>",
		Short: "Exclude a path from the check for many documents changing at once",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			updateAllowlist(cfgMgr.GetConfig(), func(d *allowlist.Data) string {
				if err := d.AddBurstPath(args[0]); err != nil {
					failf("%v", err)
				}

				return fmt.Sprintf("Excluded %q from the check for unusual bulk document changes.", args[0])
			})
		},
	}
}

func allowListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show everything that is allowed",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			d, err := allowlist.Load(allowlist.Path(cfgMgr.GetConfig()))
			if err != nil {
				failf("%v", err)
			}

			entries := d.Entries()
			if len(entries) == 0 {
				fmt.Println("Nothing is allowed. Use 'lmd-ng allow file <path>' after a false alarm.")
				return
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tTYPE\tVALUE\tDETAILS")

			for _, e := range entries {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.ID, e.Kind, e.Value, e.Detail)
			}

			w.Flush()
		},
	}
}

func allowRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <id>",
		Short: "Stop allowing an entry shown by 'allow list'",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			updateAllowlist(cfgMgr.GetConfig(), func(d *allowlist.Data) string {
				e, err := d.Remove(args[0])
				if err != nil {
					failf("Could not remove %q: %v. See 'lmd-ng allow list'.", args[0], err)
				}

				return fmt.Sprintf("No longer allowing %s %s.", e.Kind, e.Value)
			})
		},
	}
}

// updateAllowlist applies change to the stored allowlist and tells the running
// DBS to reload it. change returns the message to print.
func updateAllowlist(cfg *config.Config, change func(d *allowlist.Data) string) {
	var msg string

	err := allowlist.Update(allowlist.Path(cfg), func(d *allowlist.Data) error {
		msg = change(d)
		return nil
	})
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			failf("Not allowed to change %s. Run this command with sudo.", allowlist.Path(cfg))
		}

		failf("%v", err)
	}

	fmt.Println(msg)

	reloadAllowlist(cfg)
}

// reloadAllowlist asks a running DBS to re-read the allowlist; if none runs,
// the new list is read when it starts.
func reloadAllowlist(cfg *config.Config) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := dbs.NewClient(cfg)
	if err == nil {
		err = client.SendReloadAllowlist(ctx)
	}

	switch {
	case err == nil:
	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist):
		fmt.Println("The database server is not running; it will read the change when it starts.")
	default:
		fmt.Printf("The database server could not be told about the change (%v); restart it to apply the change: sudo lmd-ng service restart dbs\n", err)
	}
}

// knownMalwareMatch returns the signature name when path matches a hash-based
// (reliable) signature. err is set when the database server could not be asked.
func knownMalwareMatch(cfg *config.Config, path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	client, err := dbs.NewClient(cfg)
	if err != nil {
		return "", err
	}
	defer client.Close()

	results, err := client.ScanFile(ctx, path)
	if err != nil {
		return "", err
	}

	for _, r := range results {
		if scanner.TierOf(r.SignatureType) == scanner.TierHash {
			return r.SignatureName, nil
		}
	}

	return "", nil
}

// failf prints a plain message to stderr and exits with status 1.
func failf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", args...)
	os.Exit(1)
}
