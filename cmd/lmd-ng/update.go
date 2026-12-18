package main

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

func updateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "LMD-NG Signature Update",
		Run: func(cmd *cobra.Command, args []string) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := cfgMgr.GetConfig()

			updaterSvc := updater.NewUpdater(cfg)
			changed, err := updaterSvc.Update(ctx)
			if err != nil {
				log.Error("Signatures update failed", "error", err)
				os.Exit(1)
			}

			if !changed {
				log.Info("Signatures are already up to date.")
				return
			}

			log.Info("Signatures updated successfully.")

			// Notify running DBS server to reload engines
			client, err := dbs.NewClient(cfg)
			if err != nil {
				log.Warn("Could not create DBS client for reload", "error", err)
			} else {
				if err := client.SendReload(ctx); err != nil {
					log.Warn("Could not notify DBS to reload engines (DBS may not be running)", "error", err)
				} else {
					log.Info("DBS server notified to reload engines")
				}
			}
		},
	}
}
