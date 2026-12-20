package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	manualQuarantineInfo = "Manually Quarantined"
	secQuarantine        = "Quarantine"
)

func quarantineCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "quarantine",
		Short: "LMD-NG Quarantine Management",
	}

	cmd.AddCommand(quarantineListCmd())
	cmd.AddCommand(quarantineAddCmd())
	cmd.AddCommand(quarantineRestoreCmd())
	cmd.AddCommand(quarantineRemoveCmd())

	return cmd
}

// quarantineListCmd returns the `quarantine list` subcommand: one line for each
// quarantined file, with the technical details under --verbose.
func quarantineListCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("list", "List all quarantined files", cobra.NoArgs, &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Quarantine", &out, func(r *status.Report, _ *status.Spinner) {
			qm := quarantine.NewQuarantineManager(&cfgMgr.GetConfig().Quarantine)

			entries, err := qm.List(context.Background())
			if err != nil {
				log.Error("Failed to list quarantined files", "error", err)
				r.Fail(secQuarantine, "List", "could not be read", err,
					"LMD-NG could not read the quarantine folder.", "Run it as administrator: sudo lmd-ng quarantine list")
				r.Finish("Could not list the quarantine")

				return
			}

			if len(entries) == 0 {
				r.Add(secQuarantine, "Files", "none", status.Good)
				r.Finish("Quarantine is empty")

				return
			}

			for _, e := range entries {
				// Names come from the files themselves: an escape sequence or a
				// newline in one must not rewrite the operator's terminal.
				detection := util.CleanLabel(e.DetectionInfo, listLabelMax)
				if e.Cleaned {
					detection += " [cleaned]"
				}

				it := r.Add("Quarantined files", e.ShortID,
					util.CleanLabel(e.OriginalPath, listLabelMax)+"  "+detection, status.Note)

				quarantinedAt := "-"
				if !e.QuarantinedAt.IsZero() {
					quarantinedAt = e.QuarantinedAt.Format("2006-01-02 15:04:05")
				}

				engine, mode := e.DetectionEngine, e.FileMode
				if engine == "" {
					engine = "manual"
				}

				if mode == "" {
					mode = "-"
				}

				it.Detail = fmt.Sprintf("engine %s, mode %s, owner %s:%s, quarantined %s, encrypted %t",
					util.CleanLabel(engine, 256), mode,
					util.CleanLabel(e.Username, 256), util.CleanLabel(e.GroupName, 256), quarantinedAt, e.Encrypted)
			}

			r.Finish(countOf(len(entries), "file", "files") + " in quarantine")
		})
	}

	return cmd
}

// quarantineAddCmd returns the `quarantine add <file>` subcommand.
// It manually moves a file into quarantine using the fixed detection label
// "Manually Quarantined" for consistency with scan-triggered quarantine records.
func quarantineAddCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("add <file>", "Manually quarantine a file", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Quarantine Add", &out, func(r *status.Report, _ *status.Spinner) {
			filePath := args[0]

			// Verify the target file exists and is a regular file before proceeding.
			info, err := os.Stat(filePath)
			if err != nil {
				log.Error("Failed to stat file", "path", filePath, "error", err)
				r.Fail(secQuarantine, "File", "cannot be used", err, err.Error(), "Check the path and try again")
				r.Finish("Nothing was quarantined")

				return
			}

			if info.IsDir() {
				r.Fail(secQuarantine, "File", "is a folder", nil, "Only files can be quarantined.", "Name a file inside it instead")
				r.Finish("Nothing was quarantined")

				return
			}

			absFilePath, err := filepath.Abs(filePath)
			if err != nil {
				absFilePath = filePath
			}

			qm := quarantine.NewQuarantineManager(&cfgMgr.GetConfig().Quarantine)

			quarantinePath, err := qm.Quarantine(context.Background(), filePath, manualQuarantineInfo, "")
			if err != nil {
				log.Error("Failed to quarantine file", "path", filePath, "error", err)
				r.Fail(secQuarantine, "File", "could not be quarantined", err,
					"The file was left where it is.", "Run it as administrator: sudo lmd-ng quarantine add "+filePath)
				r.Finish("Nothing was quarantined")

				return
			}

			log.Info("File quarantined successfully", "original_path", absFilePath, "quarantine_path", quarantinePath)
			r.Add(secQuarantine, "Quarantined", absFilePath, status.Good)
			r.Add(secQuarantine, "Stored as", quarantinePath, status.Note)
			r.Finish("File quarantined")
		})
	}

	return cmd
}

// quarantineRestoreCmd returns the `quarantine restore <id|path>` subcommand.
// The argument may be:
//   - A full absolute path to the .quarantined file.
//   - A full 32-char hex quarantine ID.
//   - A short ID prefix (≥ 4 chars) shown in `quarantine list`.
func quarantineRestoreCmd() *cobra.Command {
	var (
		out          outputFlags
		toPath       string
		force, allow bool
	)

	cmd := reportCmd("restore <id|path>", "Restore a quarantined file", cobra.ExactArgs(1), &out)
	cmd.Long = `Restore a quarantined file.

Without --to, the file is restored to its original path and removed from
quarantine. With --to <path>, the file is decrypted to the given custom path for
analysis but REMAINS in quarantine (evidence preserved); the original path is
written to <path>.original-path.txt so it is not lost.

An existing file at the target is never overwritten unless --force is given,
and a symlink at the target is always refused. An entry marked [cleaned] is the
infected original of a file that was cleaned in place, so restoring it over
the cleaned file needs --force.

The argument can be:
  - A short ID (shown in 'quarantine list', minimum 4 chars)
  - A full 32-character quarantine ID
  - An absolute path to the quarantined file`
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if allow && toPath != "" {
			return failf("--allow only applies when restoring to the original path, not with --to.")
		}

		const title = "LMD-NG Quarantine Restore"

		if err := gate(title, &out); err != nil {
			return err
		}

		return runReport(title, &out, func(r *status.Report, _ *status.Spinner) {
			restoreEntry(r, args[0], toPath, force, allow)
		})
	}

	cmd.Flags().StringVar(&toPath, "to", "", "Restore to a custom path instead of the original (keeps the file in quarantine for evidence)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Overwrite the target if a file already exists there")
	cmd.Flags().BoolVar(&allow, "allow", false, "Also tell LMD-NG to leave this exact file alone (for false alarms)")

	return cmd
}

// resolveEntry finds the quarantined file ref names. When none matches it adds
// the failure to r and finishes it with the headline nothing.
func resolveEntry(r *status.Report, qm quarantine.Manager, ref, nothing string) (string, bool) {
	path, err := qm.ResolveByID(ref)
	if err != nil {
		log.Error("Failed to resolve quarantine entry", "ref", ref, "error", err)
		r.Fail(secQuarantine, "Entry", "not found", err, "No quarantined file matches "+util.CleanLabel(ref, 256)+".",
			"See the IDs with: lmd-ng quarantine list")
		r.Finish(nothing)

		return "", false
	}

	return path, true
}

func restoreEntry(r *status.Report, ref, toPath string, force, allow bool) {
	const nothing = "Nothing was restored"

	ctx := context.Background()
	cfg := cfgMgr.GetConfig()
	qm := quarantine.NewQuarantineManager(&cfg.Quarantine)

	quarantinePath, ok := resolveEntry(r, qm, ref, nothing)
	if !ok {
		return
	}

	if toPath != "" {
		destPath, err := qm.ExportTo(ctx, quarantinePath, toPath, force)
		if err != nil {
			log.Error("Failed to export quarantined file", "quarantine_path", quarantinePath, "error", err)
			r.Fail(secQuarantine, "Export", "failed", err, err.Error(), "Pick another path, or add --force to overwrite")
			r.Finish(nothing)

			return
		}

		log.Info("File exported for analysis", "exported_to", destPath, "quarantine_path", quarantinePath)
		r.Add(secQuarantine, "Exported to", destPath, status.Good)
		r.Add(secQuarantine, "Quarantine", "the file stays in quarantine as evidence", status.Note)
		r.Add(secQuarantine, "Original path", "saved in "+destPath+".original-path.txt", status.Note)
		r.Finish("File exported for analysis")

		return
	}

	// The allowlist entry is made from the quarantined copy before the file goes
	// back: once restored, its owner could swap the content.
	var addedID string

	if allow {
		digest, err := qm.Digest(quarantinePath)
		if err != nil {
			r.Fail(secQuarantine, "Allow", "could not be set up", err,
				"The quarantined file could not be read to allow it.", "Restore it without --allow")
			r.Finish(nothing)

			return
		}

		ok := updateAllowlist(r, cfg, func(d *allowlist.Data) (string, error) {
			entry, added := d.AddHash(digest.SHA256, digest.Size, digest.OriginalPath)
			if added {
				addedID = entry.ID
			}

			return fmt.Sprintf("Allowed %s (id %s). LMD-NG will leave this exact file alone.", util.CleanLabel(entry.Path, listLabelMax), entry.ID), nil
		})
		if !ok {
			r.Finish(nothing)

			return
		}
	}

	originalPath, err := qm.Restore(ctx, quarantinePath, force)
	if err != nil {
		if addedID != "" {
			updateAllowlist(r, cfg, func(d *allowlist.Data) (string, error) {
				if _, err := d.Remove(addedID); err != nil {
					return "", hint(fmt.Sprintf("The file was not restored, but it is still allowed: %v.", err), "lmd-ng allow remove "+addedID)
				}

				return "The file was not restored, so it is no longer allowed.", nil
			})
		}

		log.Error("Failed to restore quarantined file", "quarantine_path", quarantinePath, "error", err)
		r.Fail(secQuarantine, "Restore", "failed", err, err.Error(), "Add --force to overwrite a file at the target, or use --to <path>")
		r.Finish(nothing)

		return
	}

	log.Info("File restored successfully", "restored_to", originalPath)
	r.Add(secQuarantine, "Restored to", originalPath, status.Good)
	r.Finish("File restored")
}

// quarantineRemoveCmd returns the `quarantine remove <id|path>` subcommand.
// It permanently deletes a quarantined file and its metadata sidecar.
// A --force flag is required to proceed, acting as a safety confirmation gate
// since this operation is irreversible and the original file cannot be recovered.
func quarantineRemoveCmd() *cobra.Command {
	var (
		out   outputFlags
		force bool
	)

	cmd := reportCmd("remove <id|path>", "Permanently delete a quarantined file", cobra.ExactArgs(1), &out)
	cmd.Long = `Permanently delete a quarantined file and its metadata record.

WARNING: This operation is irreversible. The original file cannot be recovered.

The argument can be:
  - A short ID (shown in 'quarantine list', minimum 4 chars)
  - A full 32-character quarantine ID
  - An absolute path to the quarantined file

You must pass --force to confirm the deletion.`
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		const title = "LMD-NG Quarantine Remove"

		// Without --force nothing is deleted, so there is nothing to guard.
		if force {
			if err := gate(title, &out); err != nil {
				return err
			}
		}

		return runReport(title, &out, func(r *status.Report, _ *status.Spinner) {
			ref := args[0]

			if !force {
				r.Fail(secQuarantine, "Delete", "not confirmed", nil,
					"Removing a quarantined file is irreversible; the original cannot be recovered.",
					"Run it again with --force: lmd-ng quarantine remove "+strings.TrimSpace(ref)+" --force")
				r.Finish("Nothing was removed")

				return
			}

			qm := quarantine.NewQuarantineManager(&cfgMgr.GetConfig().Quarantine)

			quarantinePath, ok := resolveEntry(r, qm, ref, "Nothing was removed")
			if !ok {
				return
			}

			if err := qm.Remove(context.Background(), quarantinePath); err != nil {
				log.Error("Failed to remove quarantined file", "quarantine_path", quarantinePath, "error", err)
				r.Fail(secQuarantine, "Delete", "failed", err, err.Error(), "Run it as administrator: sudo lmd-ng quarantine remove "+ref+" --force")
				r.Finish("Nothing was removed")

				return
			}

			log.Info("Quarantined file permanently deleted", "quarantine_path", quarantinePath)
			r.Add(secQuarantine, "Deleted", quarantinePath, status.Good)
			r.Finish("Quarantined file deleted")
		})
	}

	cmd.Flags().BoolVarP(&force, "force", "f", false, "Confirm permanent deletion (required)")

	return cmd
}
