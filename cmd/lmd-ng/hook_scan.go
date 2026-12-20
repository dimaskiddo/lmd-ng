package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	hookModSec  = "modsec"
	hookGeneric = "generic"

	// The exit codes of the generic mode, those of maldet's hookscan.sh.
	hookClean    = 0
	hookError    = 1
	hookInfected = 2

	// A list of files to check may name this many, in this many bytes: the limits of maldet's.
	hookMaxEntries = 10000
	hookMaxList    = 1 << 20

	hookLabelMax = 1024
)

// exitError makes the process end with a code and print nothing more.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// hookScanFunc checks one file and returns the name of what it found, or "".
type hookScanFunc func(ctx context.Context, path string) (signature string, err error)

// hookOptions is what the command line asks of a hook scan.
type hookOptions struct {
	mode       string
	timeout    time.Duration
	failClosed bool
}

func hookScanCmd() *cobra.Command {
	var (
		opt   hookOptions
		list  string
		stdin bool
	)

	cmd := &cobra.Command{
		Use:   "hook-scan [flags] [file]",
		Short: "Check an uploaded file for a web server hook, such as ModSecurity's @inspectFile",
		Long: `Check files through the database server and say the result in a form a web
server or an upload script can read. Nothing is quarantined or sent as an alert.

In the default mode (modsec) it prints one line and exits 0: "1 OK" for a clean
file, "0 <signature>" for an infected one, which is what ModSecurity's
@inspectFile operator reads. With --mode generic it prints "CLEAN: <path>",
"INFECTED: <signature> <path>" or "ERROR: <reason>" for each file and exits 0 when
all are clean, 1 on an error and 2 when any file is infected.

An error (the database server is down, a timeout) lets the file through unless
--fail-closed is given; in modsec mode that prints "0 error: <reason>" instead.
Run it as the web server user with a client-only configuration (see
docs/HOOKSCAN.md).`,
		Args: cobra.ArbitraryArgs,
	}

	var (
		cfgErr error
		cfg    *config.Config
	)

	// A hook must always answer, so a configuration that fails to load is an
	// error to report in the verdict, not a failure before it.
	cmd.PersistentPreRunE = func(*cobra.Command, []string) error {
		consoleOut = io.Discard

		mgr, err := config.NewConfigManager(cfgFile)
		if err != nil {
			cfgErr = fmt.Errorf("failed to load configuration: %w", err)
			return nil
		}

		cfgMgr, cfg = mgr, mgr.GetConfig()
		log.InitLogger(logConfig(cfg.Logging))

		return nil
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		files, err := hookFiles(opt.mode, args, list, stdin, cmd.InOrStdin())
		if err != nil {
			return failf("%v", err)
		}

		if opt.timeout <= 0 {
			return failf("--timeout needs a time longer than zero, such as 30s.")
		}

		scan := func(context.Context, string) (string, error) { return "", cfgErr }

		if cfgErr == nil {
			client, err := dbs.NewClient(cfg)
			if err != nil {
				cfgErr = fmt.Errorf("failed to create the database client: %w", err)
			} else {
				defer client.Close()

				scan = clientHookScan(client)
			}
		}

		if code := runHook(cmd.Context(), cmd.OutOrStdout(), opt, files, scan); code != 0 {
			return exitError{code}
		}

		return nil
	}

	cmd.Flags().StringVar(&opt.mode, "mode", hookModSec, "Output form: modsec (one line for ModSecurity) or generic (a line per file, exit 0, 1 or 2)")
	cmd.Flags().DurationVar(&opt.timeout, "timeout", 30*time.Second, "Longest a file may take")
	cmd.Flags().BoolVar(&opt.failClosed, "fail-closed", false, "Reject the file when it could not be checked (modsec mode)")
	cmd.Flags().StringVar(&list, "list", "", "Check the files named in this file, one per line (generic mode)")
	cmd.Flags().BoolVar(&stdin, "stdin", false, "Check the files named on standard input, one per line (generic mode)")

	return cmd
}

// clientHookScan checks files through the database server. A detection of any
// kind names the file as infected; the server has already applied the allowlist.
func clientHookScan(client *dbs.Client) hookScanFunc {
	return func(ctx context.Context, path string) (string, error) {
		// ScanFile treats a file it cannot open as nothing to scan, which a hook
		// must not read as clean.
		f, _, err := util.OpenRegular(path)
		if err != nil {
			return "", fmt.Errorf("the file cannot be read: %w", err)
		}

		f.Close()

		results, err := client.ScanFile(ctx, path)
		if err != nil {
			return "", err
		}

		return firstSignature(results), nil
	}
}

func firstSignature(results []*scanner.ScanResult) string {
	for _, r := range results {
		if r != nil && r.SignatureName != "" {
			return r.SignatureName
		}
	}

	return ""
}

// hookFiles decides which files a hook scan checks, and refuses a combination
// of mode and inputs that cannot be answered.
func hookFiles(mode string, args []string, list string, stdin bool, in io.Reader) ([]string, error) {
	switch mode {
	case hookModSec:
		if len(args) != 1 || list != "" || stdin {
			return nil, errors.New("modsec mode checks exactly one file, given as an argument")
		}

		return args, nil

	case hookGeneric:
		if list != "" && stdin {
			return nil, errors.New("give --list or --stdin, not both")
		}

		var files []string

		files = append(files, args...)

		switch {
		case list != "":
			more, err := readHookList(list)
			if err != nil {
				return nil, err
			}

			files = append(files, more...)

		case stdin:
			more, err := readHookNames(in)
			if err != nil {
				return nil, err
			}

			files = append(files, more...)
		}

		if len(files) == 0 {
			return nil, errors.New("name a file, or give --list or --stdin")
		}

		return files, nil
	}

	return nil, fmt.Errorf("--mode must be %s or %s, not %q", hookModSec, hookGeneric, mode)
}

func readHookList(path string) ([]string, error) {
	f, _, err := util.OpenRegular(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read the list: %w", err)
	}
	defer f.Close()

	return readHookNames(f)
}

// readHookNames reads one file name per line, within the limits on a list.
func readHookNames(r io.Reader) ([]string, error) {
	var names []string

	limited := &io.LimitedReader{R: r, N: hookMaxList + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}

		if len(names) >= hookMaxEntries {
			return nil, fmt.Errorf("the list names more than %d files", hookMaxEntries)
		}

		names = append(names, line)
	}

	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("failed to read the list: %w", err)
	}

	if limited.N == 0 {
		return nil, fmt.Errorf("the list is longer than %d bytes", hookMaxList)
	}

	return names, nil
}

// runHook checks every file and writes the verdicts in the form the mode asks
// for. It returns the exit code: always 0 in modsec mode, which says the verdict
// in its output, since a program that fails is read as no match.
func runHook(ctx context.Context, w io.Writer, opt hookOptions, files []string, scan hookScanFunc) int {
	code := hookClean

	for _, path := range files {
		sig, err := hookOne(ctx, scan, path, opt.timeout)

		switch {
		case err != nil:
			log.Warn("Hook scan failed", "source", "hook-scan", "file", path, "error", err)
		case sig != "":
			log.Info("Hook scan found a threat", "source", "hook-scan", "file", path, "signature", sig)
		}

		if opt.mode == hookModSec {
			fmt.Fprintln(w, modsecLine(sig, err, opt.failClosed))

			return 0
		}

		label := util.CleanLabel(path, hookLabelMax)

		switch {
		case err != nil:
			fmt.Fprintf(w, "ERROR: %s\n", util.CleanLabel(err.Error(), hookLabelMax))

			code = max(code, hookError)
		case sig != "":
			fmt.Fprintf(w, "INFECTED: %s %s\n", util.CleanLabel(sig, hookLabelMax), label)

			code = max(code, hookInfected)
		default:
			fmt.Fprintf(w, "CLEAN: %s\n", label)
		}
	}

	return code
}

// hookOne checks one file within the timeout.
func hookOne(ctx context.Context, scan hookScanFunc, path string, timeout time.Duration) (sig string, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	defer func() {
		if r := recover(); r != nil {
			sig, err = "", fmt.Errorf("the scan failed: %v", r)
		}
	}()

	return scan(ctx, path)
}

// modsecLine is the one line ModSecurity reads: it lets the file through when
// the first character is 1 and rejects it on anything else of two or more
// characters.
func modsecLine(sig string, err error, failClosed bool) string {
	switch {
	case err != nil && failClosed:
		return "0 error: " + util.CleanLabel(err.Error(), hookLabelMax)
	case err != nil:
		return "1 error: " + util.CleanLabel(err.Error(), hookLabelMax)
	case sig != "":
		return "0 " + util.CleanLabel(sig, hookLabelMax)
	}

	return "1 OK"
}
