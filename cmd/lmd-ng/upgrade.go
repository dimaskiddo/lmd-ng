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

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/upgrade"
)

// downloadTimeout bounds the whole release download.
const downloadTimeout = 10 * time.Minute

func upgradeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade LMD-NG binary to latest release",
		Long: `Upgrade the LMD-NG binary by downloading the latest release from GitHub,
stopping services, replacing the binary, and restarting services.

Services are managed automatically:
  - If services are installed (via 'lmd-ng service install'), they are
    stopped, the binary is replaced, and they are started again. Their
    definitions are kept as they are.
  - If services are not installed, the binary is replaced on disk and
    a warning is printed to restart any running daemon process manually.`,
		RunE: runUpgrade,
	}

	cmd.Flags().BoolP("force", "f", false, "Force upgrade even if already latest version")

	return cmd
}

func runUpgrade(cmd *cobra.Command, args []string) error {
	force, _ := cmd.Flags().GetBool("force")

	cfg := cfgMgr.GetConfig()

	// Ctrl+C ends the check and the download. Once the services are stopped
	// nothing here looks at it, so an interrupt cannot leave them stopped.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	currentVer := version

	fmt.Println("LMD-NG Upgrade")
	fmt.Println(strings.Repeat("━", 62))
	fmt.Println()

	// Show commit only when both look like real SHAs (dev builds show version only)
	commitSuffix := ""
	if commit != "" && commit != "none" && isHexSHA(commit) {
		commitSuffix = fmt.Sprintf(" (%s)", commit)
	}
	fmt.Printf("  Current version: %s%s\n", currentVer, commitSuffix)
	fmt.Println()

	fmt.Println("  Checking for latest version...")

	u := upgrade.NewUpgrader(cfg)

	latestTag, latestCommitish, err := u.LatestVersion(ctx)
	if err != nil {
		log.Error("Failed to check for latest version", "error", err)
		return errReported
	}

	// Strip v prefix for consistent display (GitHub returns "v0.2.0", local has "0.2.0")
	latestVer := strings.TrimPrefix(latestTag, "v")
	latestShortCommit := latestCommitish
	if len(latestShortCommit) > 7 {
		latestShortCommit = latestShortCommit[:7]
	}
	latestDisplay := latestVer
	if latestShortCommit != "" && isHexSHA(latestShortCommit) {
		latestDisplay = latestVer + " (" + latestShortCommit + ")"
	}
	fmt.Printf("  Latest version:  %s\n", latestDisplay)
	fmt.Println()

	if upgrade.Older(latestVer, currentVer) && !force {
		fmt.Printf("  The latest release (%s) is older than this build (%s). Use --force to install it anyway.\n", latestVer, currentVer)
		return nil
	}

	if currentVer == latestVer && !force {
		if sameCommit(commit, latestCommitish) {
			fmt.Println("  Already up-to-date. Use --force to reinstall.")
			return nil
		}
		fmt.Printf("  Same version tag, but newer commit available (%s → %s).\n", commit, latestShortCommit)
	}

	if force && currentVer == latestVer {
		if sameCommit(commit, latestCommitish) {
			fmt.Println("  Force upgrade enabled. Reinstalling current version.")
		}
	}

	commitNote := ""
	if isHexSHA(latestShortCommit) {
		commitNote = " (" + latestShortCommit + ")"
	}
	fmt.Printf("  Upgrading from %s (%s) to %s%s\n", currentVer, commit, latestVer, commitNote)
	fmt.Println()

	fmt.Println("  Downloading release...")

	dlCtx, cancelDownload := context.WithTimeout(ctx, downloadTimeout)
	defer cancelDownload()

	binaryPath, cleanup, err := u.DownloadRelease(dlCtx, latestTag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		log.Error("Failed to download release", "error", err)
		return errReported
	}
	defer cleanup()

	fmt.Println("  Release downloaded successfully")
	fmt.Println()

	// Stop order is the reverse of start order: RTP before DBS.
	var active []service.Component
	for _, comp := range []service.Component{service.ComponentRTP, service.ComponentDBS} {
		if service.IsServiceInstalled(comp) {
			active = append(active, comp)
		}
	}

	atpInstalled := service.IsServiceInstalled(service.ComponentATP)

	if len(active) > 0 || atpInstalled {
		fmt.Println("  Stopping services...")

		for _, comp := range active {
			if err := service.StopService(comp); err != nil {
				log.Warn("Failed to stop service (continuing)", "component", comp, "error", err)
			} else {
				fmt.Printf("    %s stopped\n", strings.ToUpper(string(comp)))
			}
		}

		// A leftover ATP service stops last, before the binary swap, so it
		// releases the immutable flag on the executable. It is then removed
		// and not reinstalled.
		if atpInstalled {
			fmt.Println("    Releasing legacy ATP file locks...")
			if err := service.StopService(service.ComponentATP); err != nil {
				log.Warn("Failed to stop legacy ATP service (continuing)", "error", err)
			} else {
				fmt.Println("    ATP stopped")
			}

			if err := service.UninstallService(service.ComponentATP); err != nil {
				log.Warn("Failed to uninstall legacy ATP service (continuing)", "error", err)
			} else {
				fmt.Println("    ATP uninstalled")
			}
		}

		// Allow time for services to fully exit
		time.Sleep(1 * time.Second)
		fmt.Println()
	}

	fmt.Println("  Replacing binary...")

	exePath, err := os.Executable()
	if err != nil {
		log.Error("Failed to get executable path", "error", err)
		startServices(cfg, active)
		return errReported
	}

	exePath, err = filepath.EvalSymlinks(exePath)
	if err != nil {
		log.Error("Failed to resolve executable symlink", "error", err)
		startServices(cfg, active)
		return errReported
	}

	// Service names for the Windows batch trampoline, in start order.
	var serviceNames []string
	for i := len(active) - 1; i >= 0; i-- {
		serviceNames = append(serviceNames, service.ServiceName(active[i]))
	}

	if err := upgrade.ReplaceBinary(exePath, binaryPath, serviceNames); err != nil {
		// The old binary is back in place; bring the services back on it.
		log.Error("Failed to replace binary, keeping the current version", "error", err)
		startServices(cfg, active)
		return errReported
	}

	fmt.Println("    Binary replaced")
	fmt.Println()

	switch {
	case len(active) == 0:
		fmt.Println("  Services not installed. Restart daemon manually if running:")
		fmt.Println("    pkill lmd-ng && lmd-ng daemon")
		fmt.Println()

	case runtime.GOOS == "windows":
		// The running executable is locked until this process exits; the
		// trampoline swaps it and then starts the services.
		fmt.Println("  Services will start once the new binary is in place.")
		fmt.Println()

	default:
		startServices(cfg, active)
		fmt.Println()
	}

	fmt.Printf("  Upgrade complete: %s\n", exePath)
	if runtime.GOOS != "windows" {
		fmt.Printf("  Old binary saved: %s\n", exePath+".old")
	}

	return nil
}

// startServices starts the given stopped services in dependency order (DBS
// before RTP), taking the stop-ordered list the upgrade collected.
func startServices(cfg *config.Config, stopOrder []service.Component) {
	if len(stopOrder) == 0 {
		return
	}

	fmt.Println("  Starting services...")

	for i := len(stopOrder) - 1; i >= 0; i-- {
		comp := stopOrder[i]

		// Give DBS a moment to load before RTP connects.
		if comp == service.ComponentRTP {
			time.Sleep(1 * time.Second)
		}

		if err := service.StartService(comp); err != nil {
			log.Warn("Failed to start service", "component", comp, "error", err)
		} else {
			fmt.Printf("    %s started\n", strings.ToUpper(string(comp)))
		}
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
