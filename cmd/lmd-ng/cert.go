package main

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func certCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cert",
		Short: "Manage the certificates that let other machines use this database server",
	}

	cmd.AddCommand(certIssueCmd())

	return cmd
}

func certIssueCmd() *cobra.Command {
	var (
		out    outputFlags
		outDir string
		force  bool
	)

	cmd := reportCmd("issue <name>", "Create the certificate files for one remote client", cobra.ExactArgs(1), &out)
	cmd.Long = `Create ca.crt, client.crt and client.key for a machine that will use this
database server from afar (real-time protection or scans running there).

Run it on the database server. Copy the three files to the other machine,
into the certs_dir of its config, and set server.remote_address there to this
server's host:port. The server accepts only machines holding a certificate it
signed, so keep client.key private.`
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG cert issue", &out, func(r *status.Report, _ *status.Spinner) {
			const sec = "Certificate"

			cfg := cfgMgr.GetConfig()
			name := args[0]

			dir := outDir
			if dir == "" {
				dir = filepath.Join(cfg.Server.TLS.CertsDir, "clients", name)
			}

			files, err := protocol.IssueClientCert(cfg, name, dir, force)
			if err != nil {
				log.Error("Failed to issue client certificate", "name", name, "error", err)
				r.Fail(sec, "Client "+name, "not issued", err, err.Error(), "Fix the problem above and run it again")
				r.Finish("No certificate was issued")

				return
			}

			log.Info("Client certificate issued", "name", name, "dir", dir)

			for _, f := range files {
				r.Add(sec, filepath.Base(f), f, status.Good)
			}

			it := r.Add("Next", "On the other machine", "copy the three files into its certs_dir", status.Warn)
			it.Why = "The files are all it needs to talk to this server. client.key must stay private: delete " + dir + " here once the files are copied."

			network, address := cfg.Server.Endpoint()
			if network == "tcp" {
				it.Fix = fmt.Sprintf("set server.remote_address to the host and port of this server (it listens on %s), then: sudo lmd-ng service install rtp", address)
			} else {
				it.Fix = "this server listens on a unix socket; set server.network: tcp and server.address to a reachable host:port first, restart it, then set server.remote_address on the other machine"
			}

			r.Finish("Certificate issued for " + name)
		})
	}

	cmd.Flags().StringVar(&outDir, "out", "", "Folder for the files (default: <certs_dir>/clients/<name>)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Replace files that already exist there")

	return cmd
}
