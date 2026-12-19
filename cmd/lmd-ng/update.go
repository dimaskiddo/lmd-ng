package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

func updateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "LMD-NG Signature Update",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			cfg := cfgMgr.GetConfig()

			updaterSvc := updater.NewUpdater(cfg)
			changed, err := updaterSvc.Update(ctx)
			if err != nil {
				log.Error("Signatures update failed", "error", err)
				return errReported
			}

			if !changed {
				log.Info("Signatures are already up to date.")
				return nil
			}

			log.Info("Signatures updated successfully.")

			// Notify running DBS server to reload engines
			client, err := dbs.NewClient(cfg)
			if err != nil {
				log.Warn("Could not create DBS client for reload", "error", err)
				return nil
			}
			defer client.Close()

			if err := client.SendReload(ctx); err != nil {
				log.Warn("Could not notify DBS to reload engines (DBS may not be running)", "error", err)
			} else {
				log.Info("DBS server notified to reload engines")
			}

			return nil
		},
	}
}
