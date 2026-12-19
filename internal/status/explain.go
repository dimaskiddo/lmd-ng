package status

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"strings"
	"syscall"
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

func explainServer(err error, what, cmd string) (why, fix string) {
	var (
		unknownAuthority x509.UnknownAuthorityError
		invalid          x509.CertificateInvalidError
		hostname         x509.HostnameError
		netErr           net.Error
	)

	text := strings.ToLower(err.Error())

	switch {
	case errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES):
		return "LMD-NG is not allowed to read its own files with your account, so it cannot reach " + what + ".",
			"Run the command as administrator: sudo lmd-ng " + cmd

	case errors.As(err, &unknownAuthority) || errors.As(err, &invalid) || errors.As(err, &hostname) ||
		strings.Contains(text, "tls:") || strings.Contains(text, "x509:") || strings.Contains(text, "certificate"):
		return "The security certificates used between LMD-NG's parts do not match, so " + what + " refuses the connection. " +
				"This happens when the certificates were regenerated while one part kept running.",
			"Restart both parts: sudo lmd-ng service restart dbs && sudo lmd-ng service restart rtp"

	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return what + " did not answer in time. It may be busy loading signatures or stuck.",
			"Wait a minute and try again. If it keeps happening, restart it: sudo lmd-ng service restart dbs"

	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNRESET) ||
		strings.Contains(text, "connection refused") || strings.Contains(text, "no such file"):
		return what + " is not running, so nothing is checking your files right now.",
			"sudo lmd-ng service start dbs (or, without a service: lmd-ng daemon dbs)"

	case strings.Contains(text, "unknown message type") || strings.Contains(text, "unexpected message type"):
		return what + " speaks a different version of LMD-NG than this command.",
			"Restart it after an upgrade so both are the same version: sudo lmd-ng service restart dbs"
	}

	return "Something unexpected went wrong while talking to " + what + ".", "Run 'lmd-ng status --verbose' and check the LMD-NG log file."
}
