package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"time"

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

	cmd.AddCommand(certIssueCmd(), certListCmd(), certRevokeCmd())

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
signed, so keep client.key private. A client that is lost or no longer trusted
is cut off with 'lmd-ng cert revoke <name>'.`
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Cert Issue", &out, func(r *status.Report, _ *status.Spinner) {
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

			if _, tcpAddr := cfg.Server.Listeners(); tcpAddr != "" {
				it.Fix = fmt.Sprintf("set server.remote_address to the host and port of this server (it listens on %s), then: sudo lmd-ng service install rtp", tcpAddr)
			} else {
				it.Fix = "this server listens on a unix socket only; set server.network: both and server.address to a reachable host:port first, restart it, then set server.remote_address on the other machine"
			}

			r.Finish("Certificate issued for " + name)
		})
	}

	cmd.Flags().StringVar(&outDir, "out", "", "Folder for the files (default: <certs_dir>/clients/<name>)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Replace files that already exist there")

	return cmd
}

func certListCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("list", "Show the client certificates this server issued", cobra.NoArgs, &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Cert List", &out, func(r *status.Report, _ *status.Spinner) {
			recs, err := protocol.ListClientCerts(cfgMgr.GetConfig())
			if err != nil {
				log.Error("Failed to read the client certificate list", "error", err)
				r.Fail(clientsSection, "Client certificates", "not read", err, err.Error(), "Fix the problem above and run it again")
				r.Finish("The list could not be read")

				return
			}

			listClients(r, recs, time.Now())
			r.Finish("Client certificates")
		})
	}

	return cmd
}

// listClients adds one row per certificate, the ones still accepted first.
func listClients(r *status.Report, recs []protocol.ClientRecord, now time.Time) {
	if len(recs) == 0 {
		r.Add(clientsSection, "Clients", "none issued yet (see 'lmd-ng cert issue')", status.Note)
		return
	}

	recs = slices.Clone(recs)
	slices.SortStableFunc(recs, func(a, b protocol.ClientRecord) int {
		if aa, bb := a.Active(now), b.Active(now); aa != bb {
			if aa {
				return -1
			}

			return 1
		}

		return a.Issued.Compare(b.Issued)
	})

	const day = "2006-01-02"

	for _, rec := range recs {
		var (
			value string
			sev   = status.Note
		)

		switch {
		case !rec.Revoked.IsZero():
			value = "revoked " + rec.Revoked.Format(day)
		case !rec.Active(now):
			value = "expired " + rec.Expires.Format(day)
		default:
			value, sev = "accepted until "+rec.Expires.Format(day), status.Good
		}

		r.Add(clientsSection, rec.Name, value, sev).Detail = "serial " + rec.Serial
	}
}

func certRevokeCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("revoke <name|serial|file>", "Stop accepting a client certificate", cobra.ExactArgs(1), &out)
	cmd.Long = `Cut a client off from this database server: the certificate is refused from
now on, and a connection it already holds is closed at its next request. The
running server notices within a second; nothing needs a restart.

Give the name used with 'cert issue' (every active certificate of that name),
a serial number from 'cert list', or the path of a client.crt file. This
host's own certificates cannot be revoked.`
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Cert Revoke", &out, func(r *status.Report, _ *status.Spinner) {
			revoked, err := protocol.RevokeClientCert(cfgMgr.GetConfig(), args[0])
			if err != nil {
				log.Error("Failed to revoke client certificate", "target", args[0], "error", err)
				r.Fail(clientsSection, "Client "+args[0], "not revoked", err, err.Error(), "Run 'lmd-ng cert list' to see the names and serial numbers")
				r.Finish("Nothing was revoked")

				return
			}

			for _, rec := range revoked {
				log.Info("Client certificate revoked", "name", rec.Name, "serial", rec.Serial)
				r.Add(clientsSection, rec.Name, "revoked", status.Good).Detail = "serial " + rec.Serial
			}

			r.Add("Next", "Running server", "refuses it within a second; nothing to restart", status.Good)
			r.Finish("Certificate revoked")
		})
	}

	return cmd
}

const clientsSection = "Client certificates"
