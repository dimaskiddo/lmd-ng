package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	secAllow   = "Allowlist"
	allowTitle = "LMD-NG Allow"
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
	var (
		out outputFlags
		yes bool
	)

	cmd := reportCmd("file <path>", "Never report or quarantine this exact file", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := gate(allowTitle, &out); err != nil {
			return err
		}

		return runReport(allowTitle, &out, func(r *status.Report, sp *status.Spinner) {
			cfg := cfgMgr.GetConfig()

			path, err := filepath.Abs(args[0])
			if err != nil {
				r.Fail(secAllow, "File", "cannot be used", err, err.Error(), "Check the path and try again")
				r.Finish(nothingChanged)

				return
			}

			if !yes {
				sp.Set("Checking the file against the known-malware signatures...")

				sig, err := knownMalwareMatch(cfg, path)

				switch {
				case sig != "":
					r.Fail(secAllow, "File", "matches a known-malware signature ("+util.CleanLabel(sig, 256)+")", nil,
						"Allowing it means LMD-NG will never report or quarantine this exact file.",
						"If you are sure it is safe, run the command again with --yes")
					r.Finish(nothingChanged)

					return

				case err != nil:
					r.Fail(secAllow, "File", "could not be checked against the known-malware signatures", err,
						"LMD-NG could not ask the database server whether this file is known malware.",
						"If you are sure it is safe, run the command again with --yes")
					r.Finish(nothingChanged)

					return
				}
			}

			allowChange(r, cfg, "File allowed", func(d *allowlist.Data) (string, error) {
				entry, err := d.AddFile(path)
				if err != nil {
					return "", fmt.Errorf("could not allow %s: %w", path, err)
				}

				return fmt.Sprintf("Allowed %s (id %s). LMD-NG will leave this exact file alone, wherever it is.", entry.Path, entry.ID), nil
			})
		})
	}

	cmd.Flags().BoolVar(&yes, "yes", false, "Allow the file even if it matches a known-malware signature")

	return cmd
}

func allowSignatureCmd() *cobra.Command {
	var (
		out outputFlags
		yes bool
	)

	cmd := reportCmd("signature <name-pattern>", "Never report detections with this signature name (* works as a wildcard)", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := gate(allowTitle, &out); err != nil {
			return err
		}

		return runReport(allowTitle, &out, func(r *status.Report, _ *status.Spinner) {
			if strings.Trim(args[0], "*?") == "" && !yes {
				r.Fail(secAllow, "Signature", "matches every signature", nil,
					fmt.Sprintf("%q would turn all detections off.", args[0]),
					"If that is really what you want, run the command again with --yes")
				r.Finish(nothingChanged)

				return
			}

			allowChange(r, cfgMgr.GetConfig(), "Signature allowed", func(d *allowlist.Data) (string, error) {
				if err := d.AddSignature(args[0]); err != nil {
					return "", err
				}

				return fmt.Sprintf("Allowed signature %q. Files matching it will no longer be reported.", args[0]), nil
			})
		})
	}

	cmd.Flags().BoolVar(&yes, "yes", false, "Allow a pattern that matches every signature")

	return cmd
}

func allowBurstCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("burst <path-pattern>", "Exclude a path from the check for many documents changing at once", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := gate(allowTitle, &out); err != nil {
			return err
		}

		return runReport(allowTitle, &out, func(r *status.Report, _ *status.Spinner) {
			allowChange(r, cfgMgr.GetConfig(), "Path excluded", func(d *allowlist.Data) (string, error) {
				if err := d.AddBurstPath(args[0]); err != nil {
					return "", err
				}

				return fmt.Sprintf("Excluded %q from the check for unusual bulk document changes.", args[0]), nil
			})
		})
	}

	return cmd
}

func allowListCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("list", "Show everything that is allowed", cobra.NoArgs, &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Allow List", &out, func(r *status.Report, _ *status.Spinner) {
			d, err := allowlist.Load(allowlist.Path(cfgMgr.GetConfig()))
			if err != nil {
				r.Fail(secAllow, "List", "could not be read", err, err.Error(), "Check the permissions of the allowlist file")
				r.Finish("Could not read the allowlist")

				return
			}

			entries := d.Entries()
			if len(entries) == 0 {
				r.Add(secAllow, "Entries", "none", status.Good)
				r.Add(secAllow, "Tip", "use 'lmd-ng allow file <path>' after a false alarm", status.Note)
				r.Finish("Nothing is allowed")

				return
			}

			for _, e := range entries {
				it := r.Add("Allowed", e.ID, string(e.Kind)+": "+util.CleanLabel(e.Value, listLabelMax), status.Note)
				it.Detail = util.CleanLabel(e.Detail, listLabelMax)
			}

			r.Finish(countOf(len(entries), "entry", "entries") + " allowed")
		})
	}

	return cmd
}

func allowRemoveCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("remove <id>", "Stop allowing an entry shown by 'allow list'", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := gate(allowTitle, &out); err != nil {
			return err
		}

		return runReport(allowTitle, &out, func(r *status.Report, _ *status.Spinner) {
			allowChange(r, cfgMgr.GetConfig(), "Entry removed", func(d *allowlist.Data) (string, error) {
				e, err := d.Remove(args[0])
				if err != nil {
					return "", hint(fmt.Sprintf("Could not remove %q: %v.", args[0], err), "See the IDs with: lmd-ng allow list")
				}

				return fmt.Sprintf("No longer allowing %s %s.", e.Kind, util.CleanLabel(e.Value, listLabelMax)), nil
			})
		})
	}

	return cmd
}

// allowChange applies change and finishes the report with done, or with
// nothingChanged when the list was not changed.
func allowChange(r *status.Report, cfg *config.Config, done string, change func(d *allowlist.Data) (string, error)) {
	if !updateAllowlist(r, cfg, change) {
		done = nothingChanged
	}

	r.Finish(done)
}

// updateAllowlist applies change to the stored allowlist and tells the running
// DBS to reload it. change returns the message to show, or the error that
// stops the update: the allowlist lock is released before this returns. The
// outcome goes into r; the result says whether the list was changed.
func updateAllowlist(r *status.Report, cfg *config.Config, change func(d *allowlist.Data) (string, error)) bool {
	var msg string

	err := allowlist.Update(allowlist.Path(cfg), func(d *allowlist.Data) (err error) {
		msg, err = change(d)
		return err
	})
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.Fail(secAllow, "Change", "not allowed", err, "Not allowed to change "+allowlist.Path(cfg)+".", "Run this command with sudo")

			return false
		}

		failErr(r, secAllow, "Change", "not made", err)

		return false
	}

	r.Add(secAllow, "Change", msg, status.Good)

	reloadAllowlist(r, cfg)

	return true
}

// reloadAllowlist asks a running DBS to re-read the allowlist; if none runs,
// the new list is read when it starts.
func reloadAllowlist(r *status.Report, cfg *config.Config) {
	// The list stays on this host: its scans send it to the server themselves,
	// and a remote server would refuse a reload from here.
	if cfg.Server.Remote() {
		r.Add(secAllow, "Database server", "gets this host's list with its next scan", status.Note)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := dbs.NewClient(cfg)
	if err == nil {
		defer client.Close()

		err = client.SendReloadAllowlist(ctx)
	}

	const label = "Database server"

	switch {
	case err == nil:
		r.Add(secAllow, label, "told to read the change", status.Good)

	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist):
		r.Add(secAllow, label, "not running; it reads the change when it starts", status.Note)

	default:
		it := r.Add(secAllow, label, "could not be told about the change", status.Warn)
		it.Why, it.Detail = "It keeps using the old list until it is restarted.", err.Error()
		it.Fix = "sudo lmd-ng service restart dbs"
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

	// ScanFile waits for a restarting server; a command the operator is watching should fail at once.
	if err := client.Ping(ctx); err != nil {
		return "", err
	}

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
