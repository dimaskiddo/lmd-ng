package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const manualQuarantineInfo = "Manually Quarantined"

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

// quarantineListCmd returns the `quarantine list` subcommand.
// It prints all quarantined files as a formatted table showing the short ID,
// original file path, detection info, and whether the file is encrypted.
func quarantineListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all quarantined files",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := cfgMgr.GetConfig()
			qm := quarantine.NewQuarantineManager(&cfg.Quarantine)

			entries, err := qm.List(ctx)
			if err != nil {
				log.Error("Failed to list quarantined files", "error", err)
				return errReported
			}

			if len(entries) == 0 {
				fmt.Println("No quarantined files found.")
				return nil
			}

			// Use tabwriter to produce aligned columnar output without external deps.
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			defer w.Flush()

			fmt.Fprintln(w, "SHORT ID\tORIGINAL PATH\tDETECTION\tENGINE\tMODE\tOWNER\tQUARANTINED AT\tENCRYPTED")
			fmt.Fprintln(w, "--------\t-------------\t---------\t------\t----\t-----\t--------------\t---------")

			for _, e := range entries {
				encrypted := "no"
				if e.Encrypted {
					encrypted = "yes"
				}

				// Names come from the files themselves: an escape sequence or a
				// newline in one must not rewrite the operator's terminal.
				owner := fmt.Sprintf("%s:%s", util.CleanLabel(e.Username, 256), util.CleanLabel(e.GroupName, 256))

				quarantinedAt := "-"
				if !e.QuarantinedAt.IsZero() {
					quarantinedAt = e.QuarantinedAt.Format("2006-01-02 15:04:05")
				}

				mode := e.FileMode
				if mode == "" {
					mode = "-"
				}

				engine := e.DetectionEngine
				if engine == "" {
					engine = "manual"
				}

				detection := util.CleanLabel(e.DetectionInfo, listLabelMax)
				if e.Cleaned {
					detection += " [cleaned]"
				}

				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					e.ShortID, util.CleanLabel(e.OriginalPath, listLabelMax), detection,
					util.CleanLabel(engine, 256), mode, owner, quarantinedAt, encrypted)
			}

			return nil
		},
	}
}

// quarantineAddCmd returns the `quarantine add <file>` subcommand.
// It manually moves a file into quarantine using the fixed detection label
// "Manually Quarantined" for consistency with scan-triggered quarantine records.
func quarantineAddCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "add <file>",
		Short: "Manually quarantine a file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			filePath := args[0]

			// Verify the target file exists and is a regular file before proceeding.
			info, err := os.Stat(filePath)
			if err != nil {
				if os.IsNotExist(err) {
					log.Error("File not found", "path", filePath)
				} else {
					log.Error("Failed to stat file", "path", filePath, "error", err)
				}
				return errReported
			}

			if info.IsDir() {
				log.Error("Target is a directory; only files can be quarantined", "path", filePath)
				return errReported
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := cfgMgr.GetConfig()
			qm := quarantine.NewQuarantineManager(&cfg.Quarantine)

			absFilePath, err := filepath.Abs(filePath)
			if err != nil {
				absFilePath = filePath
			}

			quarantinePath, err := qm.Quarantine(ctx, filePath, manualQuarantineInfo, "")
			if err != nil {
				log.Error("Failed to quarantine file", "path", filePath, "error", err)
				return errReported
			}

			log.Info("File quarantined successfully", "original_path", absFilePath, "quarantine_path", quarantinePath)

			return nil
		},
	}
}

// quarantineRestoreCmd returns the `quarantine restore <id|path>` subcommand.
// The argument may be:
//   - A full absolute path to the .quarantined file.
//   - A full 32-char hex quarantine ID.
//   - A short ID prefix (≥ 4 chars) shown in `quarantine list`.
func quarantineRestoreCmd() *cobra.Command {
	var toPath string
	var force, allow bool

	cmd := &cobra.Command{
		Use:   "restore <id|path>",
		Short: "Restore a quarantined file",
		Long: `Restore a quarantined file.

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
  - An absolute path to the quarantined file`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]

			if allow && toPath != "" {
				return failf("--allow only applies when restoring to the original path, not with --to.")
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := cfgMgr.GetConfig()
			qm := quarantine.NewQuarantineManager(&cfg.Quarantine)

			quarantinePath, err := qm.ResolveByID(ref)
			if err != nil {
				log.Error("Failed to resolve quarantine entry", "ref", ref, "error", err)
				return errReported
			}

			if toPath != "" {
				destPath, err := qm.ExportTo(ctx, quarantinePath, toPath, force)
				if err != nil {
					log.Error("Failed to export quarantined file", "quarantine_path", quarantinePath, "error", err)
					return errReported
				}
				fmt.Fprintf(os.Stderr,
					"Exported quarantined file to %s.\n"+
						"The file REMAINS in quarantine (evidence preserved).\n"+
						"Original path recorded in %s.original-path.txt\n",
					destPath, destPath)
				log.Info("File exported for analysis", "exported_to", destPath, "quarantine_path", quarantinePath)
				return nil
			}

			// The allowlist entry is made from the quarantined copy before the
			// file goes back: once restored, its owner could swap the content.
			var addedID string

			if allow {
				digest, err := qm.Digest(quarantinePath)
				if err != nil {
					return failf("Could not read the quarantined file to allow it: %v", err)
				}

				err = updateAllowlist(cfg, func(d *allowlist.Data) (string, error) {
					entry, added := d.AddHash(digest.SHA256, digest.Size, digest.OriginalPath)
					if added {
						addedID = entry.ID
					}

					return fmt.Sprintf("Allowed %s (id %s). LMD-NG will leave this exact file alone.", entry.Path, entry.ID), nil
				})
				if err != nil {
					return err
				}
			}

			originalPath, err := qm.Restore(ctx, quarantinePath, force)
			if err != nil {
				if addedID != "" {
					updateAllowlist(cfg, func(d *allowlist.Data) (string, error) {
						d.Remove(addedID)
						return "The file was not restored, so it is no longer allowed.", nil
					})
				}

				log.Error("Failed to restore quarantined file", "quarantine_path", quarantinePath, "error", err)
				return errReported
			}

			log.Info("File restored successfully", "restored_to", originalPath)

			return nil
		},
	}

	cmd.Flags().StringVar(&toPath, "to", "", "Restore to a custom path instead of the original (keeps the file in quarantine for evidence)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Overwrite the target if a file already exists there")
	cmd.Flags().BoolVar(&allow, "allow", false, "Also tell LMD-NG to leave this exact file alone (for false alarms)")

	return cmd
}

// quarantineRemoveCmd returns the `quarantine remove <id|path>` subcommand.
// It permanently deletes a quarantined file and its metadata sidecar.
// A --force flag is required to proceed, acting as a safety confirmation gate
// since this operation is irreversible and the original file cannot be recovered.
func quarantineRemoveCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "remove <id|path>",
		Short: "Permanently delete a quarantined file",
		Long: `Permanently delete a quarantined file and its metadata record.

WARNING: This operation is irreversible. The original file cannot be recovered.

The argument can be:
  - A short ID (shown in 'quarantine list', minimum 4 chars)
  - A full 32-character quarantine ID
  - An absolute path to the quarantined file

You must pass --force to confirm the deletion.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !force {
				fmt.Fprintln(os.Stderr, "ERROR: quarantine remove is irreversible. Pass --force to confirm permanent deletion.")
				return errReported
			}

			ref := args[0]

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := cfgMgr.GetConfig()
			qm := quarantine.NewQuarantineManager(&cfg.Quarantine)

			quarantinePath, err := qm.ResolveByID(ref)
			if err != nil {
				log.Error("Failed to resolve quarantine entry", "ref", ref, "error", err)
				return errReported
			}

			if err := qm.Remove(ctx, quarantinePath); err != nil {
				log.Error("Failed to remove quarantined file", "quarantine_path", quarantinePath, "error", err)
				return errReported
			}

			log.Info("Quarantined file permanently deleted", "quarantine_path", quarantinePath)

			return nil
		},
	}

	cmd.Flags().BoolVarP(&force, "force", "f", false, "Confirm permanent deletion (required)")

	return cmd
}
