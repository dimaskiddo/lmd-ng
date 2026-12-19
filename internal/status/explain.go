package status

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"strings"
	"syscall"

	"github.com/dimaskiddo/lmd-ng/internal/protocol"
)

// explain turns a low-level error into words a non-expert can act on. why says
// what is wrong and what it means; fix is the command that usually helps. what
// names the thing that failed, for example "the database server", and cmd is
// the command the user ran, for the administrator hint.
func explain(err error, what, cmd string) (why, fix string) {
	why, fix = explainServer(err, what, cmd)

	return capitalize(why), fix
}

// explainFolder is explain for a folder LMD-NG could not use.
func explainFolder(err error, dir, cmd string) (why, fix string) {
	switch {
	case errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EROFS):
		return "LMD-NG cannot write to " + dir + " with your account.", "Run it as administrator: sudo lmd-ng " + cmd

	case errors.Is(err, fs.ErrNotExist):
		return dir + " does not exist.", "Run once as administrator so LMD-NG creates it: sudo lmd-ng " + cmd

	case errors.Is(err, syscall.ENOSPC):
		return "The disk holding " + dir + " is full.", "Free some space on that disk"
	}

	return "Something prevented LMD-NG from writing to " + dir + ".", "Check who owns the folder and that the disk has free space"
}

// serverFailure is what kind of trouble an error from the database server is.
type serverFailure int

const (
	failOther serverFailure = iota
	failPermission
	failCertificate
	failTimeout
	failMissingFile
	failUnreachable
	failVersion
)

func classifyServerError(err error) serverFailure {
	var (
		unknownAuthority x509.UnknownAuthorityError
		invalid          x509.CertificateInvalidError
		hostname         x509.HostnameError
		netErr           net.Error
	)

	text := strings.ToLower(err.Error())

	switch {
	case errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES):
		return failPermission

	case errors.As(err, &unknownAuthority) || errors.As(err, &invalid) || errors.As(err, &hostname) ||
		strings.Contains(text, "tls:") || strings.Contains(text, "x509:") || strings.Contains(text, "certificate"):
		return failCertificate

	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return failTimeout

	case errors.Is(err, fs.ErrNotExist) || strings.Contains(text, "no such file"):
		return failMissingFile

	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		strings.Contains(text, "connection refused") || strings.Contains(text, "no route to host") ||
		strings.Contains(text, "no such host") || strings.Contains(text, "network is unreachable"):
		return failUnreachable

	case strings.Contains(text, protocol.UnknownMessage) || strings.Contains(text, "unexpected message type"):
		return failVersion
	}

	return failOther
}

func explainServer(err error, what, cmd string) (why, fix string) {
	switch classifyServerError(err) {
	case failPermission:
		return "LMD-NG is not allowed to read its own files with your account, so it cannot reach " + what + ".",
			"Run the command as administrator: sudo lmd-ng " + cmd

	case failCertificate:
		return "The security certificates used between LMD-NG's parts do not match, so " + what + " refuses the connection. " +
				"This happens when the certificates were regenerated while one part kept running.",
			"Restart both parts: sudo lmd-ng service restart dbs && sudo lmd-ng service restart rtp"

	case failTimeout:
		return what + " did not answer in time. It may be busy loading signatures or stuck.",
			"Wait a minute and try again. If it keeps happening, restart it: sudo lmd-ng service restart dbs"

	case failMissingFile, failUnreachable:
		return what + " is not running, so nothing is checking your files right now.",
			"sudo lmd-ng service start dbs (or, without a service: lmd-ng daemon dbs)"

	case failVersion:
		return what + " speaks a different version of LMD-NG than this command.",
			"Restart it after an upgrade so both are the same version: sudo lmd-ng service restart dbs"
	}

	return "Something unexpected went wrong while talking to " + what + ".", "Run 'lmd-ng status --verbose' and check the LMD-NG log file."
}

// explainRemote is explain for a database server on another machine: this host
// cannot start or restart it, so the fixes are about the network, the
// certificates and the server's own host.
func explainRemote(err error, addr string) (why, fix string) {
	server := "the database server at " + addr

	switch classifyServerError(err) {
	case failPermission:
		why, fix = "LMD-NG is not allowed to read its own certificate files with your account, so it cannot reach "+server+".",
			"Run the command with sudo"

	case failCertificate:
		why, fix = server+" refuses the connection: the certificate files here were not issued by its CA, or have been replaced there.",
			"On the database server run 'lmd-ng cert issue <name>' again and copy ca.crt, client.crt and client.key into this host's certs_dir"

	case failMissingFile:
		why, fix = "A certificate file this host needs to reach "+server+" is missing.",
			"On the database server run 'lmd-ng cert issue <name>' and copy ca.crt, client.crt and client.key into this host's certs_dir"

	case failTimeout:
		why, fix = server+" did not answer in time. The network or a firewall may be in the way, or it is busy.",
			"Check that the server is running and that port "+portOf(addr)+" is open between the two machines"

	case failUnreachable:
		why, fix = server+" cannot be reached, so nothing is checking your files right now.",
			"On that machine run 'lmd-ng status'; make sure it listens on a network address (server.network: tcp) and the firewall allows port "+portOf(addr)

	case failVersion:
		why, fix = server+" speaks a different version of LMD-NG than this host.",
			"Upgrade both machines to the same version: lmd-ng upgrade"

	default:
		why, fix = "Something unexpected went wrong while talking to "+server+".", "Run 'lmd-ng status --verbose' and check the LMD-NG log file."
	}

	return capitalize(why), fix
}

func portOf(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		return port
	}

	return addr
}
