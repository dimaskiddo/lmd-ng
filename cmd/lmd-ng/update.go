package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/disinfect"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
)

func updateCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("update", "LMD-NG Signature Update", cobra.NoArgs, &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG update", &out, runUpdate)
	}

	return cmd
}

func runUpdate(r *status.Report, sp *status.Spinner) {
	const (
		secSig = "Signatures"
		secDBS = "Database server"
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := cfgMgr.GetConfig()

	updaterSvc := updater.NewUpdater(cfg)

	if cfg.Server.Remote() {
		updateRemoteHost(ctx, r, sp, cfg, updaterSvc)
		return
	}

	before, _ := updaterSvc.CurrentLMDVersion()

	sp.Set("Checking for new signatures...")

	changed, err := updaterSvc.Update(ctx)
	if err != nil {
		log.Error("Signatures update failed", "error", err)
		r.Fail(secSig, "Update", "failed", err,
			"The signatures were not changed; the ones you had keep working.",
			"Check the network connection and the updater addresses in the config file, then run: lmd-ng update")
		r.Finish("Update failed")

		return
	}

	after, _ := updaterSvc.CurrentLMDVersion()

	switch {
	case !changed:
		r.Add(secSig, "Signatures", versionNote("already up to date", after), status.Good)

	case before == "" || before == after:
		r.Add(secSig, "Signatures", versionNote("updated", after), status.Good)

	default:
		r.Add(secSig, "Signatures", fmt.Sprintf("updated from %s to %s", before, after), status.Good)
	}

	if cfg.Scanner.ClamAVEnabled {
		r.Add(secSig, "ClamAV signatures", "checked", status.Good)
	}

	if cfg.Quarantine.Clean {
		if rules, err := disinfect.Load(cfg.CleanRulesDir()); err == nil {
			r.Add(secSig, "Cleaner rules", fmt.Sprintf("%d loaded", rules.Len()), status.Good)
		}
	}

	if !changed {
		r.Finish("Signatures are up to date")

		return
	}

	sp.Set("Telling the database server...")

	reloadDBS(ctx, r, cfg, secDBS)
	r.Finish("Signatures updated")
}

// updateRemoteHost is the update of a host that uses a database server on
// another machine: the signatures live there, so only the cleaner rules, which
// the clean step of this host reads, are fetched.
func updateRemoteHost(ctx context.Context, r *status.Report, sp *status.Spinner, cfg *config.Config, u *updater.Updater) {
	const sec = "Signatures"

	r.Add(sec, "Signatures", "kept on the database server at "+cfg.Server.RemoteAddress+"; update them there with 'lmd-ng update'", status.Note)

	if !cfg.Quarantine.Clean {
		r.Finish("Nothing to update on this host")

		return
	}

	sp.Set("Updating the cleaner rules...")

	if err := u.UpdateCleanRules(ctx); err != nil {
		log.Warn("Cleaner rule update failed", "error", err)
		r.Fail(sec, "Cleaner rules", "not updated", err, "Cleaning keeps using the rules this host already has.",
			"Check the network connection, then run: lmd-ng update")
		r.Finish("Update failed")

		return
	}

	if rules, err := disinfect.Load(cfg.CleanRulesDir()); err == nil {
		r.Add(sec, "Cleaner rules", fmt.Sprintf("%d loaded", rules.Len()), status.Good)
	}

	r.Finish("Cleaner rules are up to date")
}

// reloadDBS asks a running database server to load the new signatures.
func reloadDBS(ctx context.Context, r *status.Report, cfg *config.Config, section string) {
	client, err := dbs.NewClient(cfg)
	if err != nil {
		log.Warn("Could not create DBS client for reload", "error", err)
		r.ServerProblem(cfg.Server.RemoteAddress, section, "Reload", "not done", status.Warn, err, "update")

		return
	}
	defer client.Close()

	if err := client.SendReload(ctx); err != nil {
		log.Warn("Could not notify DBS to reload engines (DBS may not be running)", "error", err)
		r.ServerProblem(cfg.Server.RemoteAddress, section, "Reload", "not done", status.Warn, err, "update").Why =
			"The new signatures load the next time the database server starts."

		return
	}

	r.Add(section, "Reload", "new signatures loaded", status.Good)
}

func versionNote(what, version string) string {
	if version == "" {
		return what
	}

	return what + " (version " + version + ")"
}
