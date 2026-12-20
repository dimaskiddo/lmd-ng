package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/status"
	"github.com/dimaskiddo/lmd-ng/internal/upgrade"
)

// downloadTimeout bounds the whole release download.
const downloadTimeout = 10 * time.Minute

func upgradeCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("upgrade", "Upgrade LMD-NG binary to latest release", cobra.NoArgs, &out)
	cmd.Long = `Upgrade the LMD-NG binary by downloading the latest release from GitHub,
stopping services, replacing the binary, and restarting services.

Services are managed automatically:
  - If services are installed (via 'lmd-ng service install'), they are
    stopped, the binary is replaced, and they are started again. Their
    definitions are kept as they are.
  - If services are not installed, the binary is replaced on disk and
    a warning is printed to restart any running daemon process manually.`
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		force, _ := cmd.Flags().GetBool("force")

		const title = "LMD-NG Upgrade"

		if err := gate(title, &out); err != nil {
			return err
		}

		return runReport(title, &out, func(r *status.Report, sp *status.Spinner) {
			runUpgrade(r, sp, force)
		})
	}

	cmd.Flags().BoolP("force", "f", false, "Force upgrade even if already latest version")

	return cmd
}

// buildLabel is the version with its commit when that looks like a real SHA;
// development builds show the version only.
func buildLabel(ver, sha string) string {
	if sha != "" && sha != "none" && isHexSHA(sha) {
		return fmt.Sprintf("%s (%s)", ver, sha)
	}

	return ver
}

func runUpgrade(r *status.Report, sp *status.Spinner, force bool) {
	const (
		secVersion  = "Version"
		secDownload = "Download"
		secServices = "Services"
		secBinary   = "Binary"
	)

	cfg := cfgMgr.GetConfig()
	failed := "Upgrade failed, still on " + version

	// Ctrl+C ends the check and the download. Once the services are stopped
	// nothing here looks at it, so an interrupt cannot leave them stopped.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	r.Add(secVersion, "This build", buildLabel(version, commit), status.Note)

	sp.Set("Checking for the latest release...")

	u := upgrade.NewUpgrader(cfg)

	latestTag, latestCommitish, err := u.LatestVersion(ctx)
	if err != nil {
		log.Error("Failed to check for latest version", "error", err)
		r.Fail(secVersion, "Latest release", "could not be checked", err,
			"LMD-NG could not ask GitHub for the newest release.",
			"Check the network connection, then run: lmd-ng upgrade")
		r.Finish(failed)

		return
	}

	// GitHub returns "v0.2.0", the build has "0.2.0".
	latestVer := strings.TrimPrefix(latestTag, "v")

	latestShort := latestCommitish
	if len(latestShort) > 7 {
		latestShort = latestShort[:7]
	}

	if !isHexSHA(latestShort) {
		latestShort = ""
	}

	r.Add(secVersion, "Latest release", buildLabel(latestVer, latestShort), status.Note)

	switch {
	case upgrade.Older(latestVer, version) && !force:
		r.Add(secVersion, "Result", "the latest release is older than this build; use --force to install it anyway", status.Note)
		r.Finish("This build is newer than the latest release")

		return

	case version == latestVer && !force:
		if sameCommit(commit, latestCommitish) {
			r.Add(secVersion, "Result", "nothing to do; use --force to reinstall", status.Good)
			r.Finish("Already up to date")

			return
		}

		r.Add(secVersion, "Result", fmt.Sprintf("same version, newer build (%s to %s)", commit, latestShort), status.Note)
	}

	sp.Set("Downloading " + latestTag + "...")

	dlCtx, cancelDownload := context.WithTimeout(ctx, downloadTimeout)
	defer cancelDownload()

	binaryPath, cleanup, err := u.DownloadRelease(dlCtx, latestTag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		log.Error("Failed to download release", "error", err)
		r.Fail(secDownload, "Release", "could not be downloaded", err,
			"The new version was not downloaded, so nothing was changed.",
			"Check the network connection, then run: lmd-ng upgrade")
		r.Finish(failed)

		return
	}
	defer cleanup()

	r.Add(secDownload, "Release", "downloaded", status.Good)

	// Stop order is the reverse of start order: RTP before DBS.
	var active []service.Component

	for _, comp := range []service.Component{service.ComponentRTP, service.ComponentDBS} {
		if service.IsServiceInstalled(comp) {
			active = append(active, comp)
		}
	}

	atpInstalled := service.IsServiceInstalled(service.ComponentATP)

	if len(active) > 0 || atpInstalled {
		sp.Set("Stopping services...")

		for _, comp := range active {
			if err := service.StopService(comp); err != nil {
				log.Warn("Failed to stop service (continuing)", "component", comp, "error", err)
				it := r.Add(secServices, strings.ToUpper(string(comp)), "could not be stopped", status.Warn)
				it.Why, it.Detail = "The upgrade goes on, but the old version may keep running until it is restarted.", err.Error()
				it.Fix = "sudo lmd-ng service restart " + string(comp)

				continue
			}

			r.Add(secServices, strings.ToUpper(string(comp)), "stopped", status.Good)
		}

		// A leftover ATP service stops last, before the binary swap, so it
		// releases the immutable flag on the executable. It is then removed
		// and not reinstalled.
		if atpInstalled {
			switch err := service.StopService(service.ComponentATP); {
			case err != nil:
				log.Warn("Failed to stop legacy ATP service (continuing)", "error", err)
				r.Add(secServices, "ATP (removed feature)", "could not be stopped", status.Warn).Detail = err.Error()

			default:
				if err := service.UninstallService(service.ComponentATP); err != nil {
					log.Warn("Failed to uninstall legacy ATP service (continuing)", "error", err)
					r.Add(secServices, "ATP (removed feature)", "stopped, but not removed", status.Warn).Detail = err.Error()
				} else {
					r.Add(secServices, "ATP (removed feature)", "stopped and removed", status.Good)
				}
			}
		}

		// Allow time for services to fully exit.
		time.Sleep(1 * time.Second)
	}

	sp.Set("Replacing the binary...")

	exePath, err := os.Executable()
	if err == nil {
		exePath, err = filepath.EvalSymlinks(exePath)
	}

	if err != nil {
		log.Error("Failed to get executable path", "error", err)
		r.Fail(secBinary, "This program", "could not be located", err,
			"LMD-NG could not find the file it is running from, so it was not replaced.",
			"Run the upgrade again from the installed binary")
		startServices(r, secServices, active)
		r.Finish(failed)

		return
	}

	// Service names for the Windows batch trampoline, in start order.
	var serviceNames []string
	for i := len(active) - 1; i >= 0; i-- {
		serviceNames = append(serviceNames, service.ServiceName(active[i]))
	}

	if err := upgrade.ReplaceBinary(exePath, binaryPath, serviceNames); err != nil {
		// The old binary is back in place; bring the services back on it.
		log.Error("Failed to replace binary, keeping the current version", "error", err)
		r.Fail(secBinary, "Replace", "failed", err,
			"The old version is still in place and working.",
			"Run it as administrator: sudo lmd-ng upgrade")
		startServices(r, secServices, active)
		r.Finish(failed)

		return
	}

	r.Add(secBinary, "Replaced", exePath, status.Good)

	if runtime.GOOS != "windows" {
		r.Add(secBinary, "Previous version kept", exePath+".old", status.Note)
	}

	switch {
	case len(active) == 0:
		it := r.Add(secServices, "Services", "not installed", status.Warn)
		it.Why = "A daemon started by hand keeps running the old version."
		it.Fix = "pkill lmd-ng && lmd-ng daemon"

	case runtime.GOOS == "windows":
		// The running executable is locked until this process exits; the
		// trampoline swaps it and then starts the services.
		r.Add(secServices, "Restart", "services start once the new binary is in place", status.Note)

	default:
		sp.Set("Starting services...")
		startServices(r, secServices, active)
	}

	r.Finish(fmt.Sprintf("Upgraded from %s to %s", buildLabel(version, commit), buildLabel(latestVer, latestShort)))
}

// startServices starts the given stopped services in dependency order (DBS
// before RTP), taking the stop-ordered list the upgrade collected.
func startServices(r *status.Report, section string, stopOrder []service.Component) {
	started := map[service.Component]bool{}

	for i := len(stopOrder) - 1; i >= 0; i-- {
		comp := stopOrder[i]

		// Give DBS a moment to load before RTP connects, when it was started here.
		if comp == service.ComponentRTP && started[service.ComponentDBS] {
			time.Sleep(1 * time.Second)
		}

		label := strings.ToUpper(string(comp))

		if err := service.StartService(comp); err != nil {
			log.Warn("Failed to start service", "component", comp, "error", err)

			it := r.Add(section, label, "could not be started again", status.Warn)
			it.Why, it.Detail = "It is not running now.", err.Error()
			it.Fix = "sudo lmd-ng service start " + string(comp)

			continue
		}

		started[comp] = true

		r.Add(section, label, "started again", status.Good)
	}
}

// sameCommit returns true if the embedded commit matches the release's target_commitish.
// Safe default: if either is missing or target_commitish isn't a hex SHA, returns false
// (triggering an upgrade — better to re-download than miss an update).
func sameCommit(embedded, target string) bool {
	if embedded == "" || embedded == "none" || target == "" {
		return false
	}
	if !isHexSHA(target) {
		return false
	}
	return strings.HasPrefix(strings.ToLower(target), strings.ToLower(embedded))
}

// isHexSHA returns true if s contains only hexadecimal characters [0-9a-fA-F]
// and is at least 7 characters long (minimum short SHA length).
func isHexSHA(s string) bool {
	if len(s) < 7 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
