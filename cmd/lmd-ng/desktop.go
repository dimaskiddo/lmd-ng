package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/desktop"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

func desktopCmd() *cobra.Command {
	var socket string

	cmd := &cobra.Command{
		Use:   "desktop",
		Short: "Show LMD-NG alerts as desktop popups for the current user",
		Long: `Run the popup agent. It connects to the LMD-NG daemon and shows each alert in
your desktop session; it needs no special rights. Turn on notification.desktop in
the daemon's config and list your account under notification.desktop.users.

Run 'lmd-ng desktop enable' once to start the agent at every login.`,
		Args: cobra.NoArgs,
		// The agent runs as an ordinary user: no folders, no certificates, and a
		// config it may not be able to read, so the root command's setup is skipped.
		PersistentPreRunE: func(*cobra.Command, []string) error {
			log.InitLogger(&log.Config{Level: "info", Output: "console", Console: os.Stderr})
			return nil
		},
		RunE: func(*cobra.Command, []string) error {
			path, err := desktopSocket(socket)
			if err != nil {
				return err
			}

			desktop.ReleaseConsole()

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			desktop.Run(ctx, func(ctx context.Context) (net.Conn, error) { return desktop.Dial(ctx, path) }, desktop.NewPopup())

			return nil
		},
	}

	cmd.PersistentFlags().StringVar(&socket, "socket", "", "alert socket of the daemon (default: from the config file)")

	cmd.AddCommand(&cobra.Command{
		Use:   "enable",
		Short: "Start the popup agent at every login of the current user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := desktopSocket(socket)
			if err != nil {
				return err
			}

			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("cannot find this program: %w", err)
			}

			where, err := desktop.Enable(exe, []string{"desktop", "--socket", path})
			if err != nil {
				return fmt.Errorf("cannot set up the autostart entry: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "The popup agent will start at your next login (%s).\nTo start it now, run: lmd-ng desktop\n", where)

			return nil
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "disable",
		Short: "Stop starting the popup agent at login",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			where, err := desktop.Disable()
			if err != nil {
				return fmt.Errorf("cannot remove the autostart entry: %w", err)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "The popup agent no longer starts at login (%s).\n", where)

			return nil
		},
	})

	return cmd
}

// desktopSocket is the --socket flag, or the daemon's setting from the config
// file when the account running the agent can read it.
func desktopSocket(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}

	m, err := config.NewConfigManager(cfgFile)
	if err != nil {
		return "", fmt.Errorf("cannot read the config file to find the alert socket (%w); pass --socket <path>", err)
	}

	return m.GetConfig().Notification.Desktop.SocketPath, nil
}
