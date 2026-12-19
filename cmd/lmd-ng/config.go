package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

const (
	secConfig     = "Settings"
	configNothing = "Nothing was changed"

	encryptionKeySetting = "quarantine.encryption_key"
)

var errNotTerminal = hint("The password must be typed at a terminal; it cannot be piped in or scripted.", "Run the command from an interactive shell")

func configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Read and change settings without editing the file",
		Long: `Read and change settings without editing config.yaml by hand.

'config get' needs no password. 'config set' asks for the configuration
password, which is set once with 'config set-password' and typed at a terminal.
Running LMD-NG services pick the change up by themselves, with no restart.

Setting names are the keys of config.yaml, joined with dots, for example
logging.level or notification.email.smtp_host. A group name such as
'notification' stands for every setting below it.`,
	}

	cmd.AddCommand(configGetCmd(), configSetCmd(), configSetPasswordCmd(), configResetPasswordCmd())

	return cmd
}

// readSecret reads one line from the terminal without echo. Anything but a
// terminal is refused, so a script cannot feed it a password.
func readSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd()) //nolint:gosec // a file descriptor fits an int

	if !term.IsTerminal(fd) {
		return "", errNotTerminal
	}

	saved, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("read the terminal state: %w", err)
	}

	// Ctrl+C would end the process before ReadPassword turns echo back on.
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})

	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	defer func() {
		signal.Stop(sig)
		close(done)
	}()

	go func() {
		select {
		case <-sig:
			_ = term.Restore(fd, saved)

			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()

	fmt.Fprint(os.Stderr, prompt)

	b, err := term.ReadPassword(fd)

	fmt.Fprintln(os.Stderr)

	if err != nil {
		return "", fmt.Errorf("read from the terminal: %w", err)
	}

	return string(b), nil
}

func readNewPassword() (string, error) {
	pw, err := readSecret("New password: ")
	if err != nil {
		return "", err
	}

	if err := config.CheckStrength(pw); err != nil {
		return "", hint(sentence(err.Error()), "Run the command again with a longer password")
	}

	again, err := readSecret("Repeat new password: ")
	if err != nil {
		return "", err
	}

	if pw != again {
		return "", hint("The two passwords are not the same.", "Run the command again")
	}

	return pw, nil
}

// configPaths returns the config file in use and its password record.
func configPaths() (file, passFile string, err error) {
	file = cfgMgr.Viper.ConfigFileUsed()
	if file == "" {
		return "", "", hint("No config file is in use, so there is nothing to change.",
			"Copy config.yaml.example to config.yaml next to lmd-ng (or use --config <file>), then run the command again")
	}

	if abs, absErr := filepath.Abs(file); absErr == nil {
		file = abs
	}

	return file, config.PasswordFile(file), nil
}

// configFailure shows err as a one-item report.
func configFailure(out *outputFlags, title, label, value string, err error) error {
	return runReport(title, out, func(r *status.Report, _ *status.Spinner) {
		failErr(r, secConfig, label, value, configError(err, label))
		r.Finish(configNothing)
	})
}

// askPassword checks the configuration password typed at the terminal. The
// record is read first, so a missing or damaged one is reported before anyone
// types.
func askPassword(prompt, passFile string) error {
	rec, err := config.LoadPassword(passFile)

	switch {
	case errors.Is(err, config.ErrNoPassword):
		return hint("No configuration password is set yet.", "sudo lmd-ng config set-password")

	case errors.Is(err, config.ErrBadPasswordFile):
		return hint("The password file is damaged.", "Delete "+passFile+" and run: sudo lmd-ng config set-password")

	case err != nil:
		return err
	}

	pw, err := readSecret(prompt)
	if err != nil {
		return err
	}

	if err := rec.Check(pw); err != nil {
		if errors.Is(err, config.ErrWrongPassword) {
			log.Warn("Configuration password rejected")
			return hint("The password is wrong.", "Run the command again and type the configuration password")
		}

		return err
	}

	return nil
}

// lockedByKey counts the quarantined files that only the current encryption key opens.
func lockedByKey(cfg *config.Config) (int, error) {
	list, err := quarantine.NewQuarantineManager(&cfg.Quarantine).List(context.Background())
	if err != nil {
		return 0, err
	}

	n := 0

	for _, e := range list {
		if e.Encrypted {
			n++
		}
	}

	return n, nil
}

func maskValue(s config.Setting) string {
	switch {
	case s.Value == "":
		return "(empty)"
	case s.Secret:
		return "(hidden)"
	default:
		return s.Value
	}
}

func configGetCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("get <setting>", "Show a setting, or every setting of a group; needs no password", cobra.ExactArgs(1), &out)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runReport("LMD-NG Config Get", &out, func(r *status.Report, _ *status.Spinner) {
			settings, err := config.Lookup(cfgMgr.GetConfig(), args[0])
			if err != nil {
				failErr(r, secConfig, args[0], "not a setting", configError(err, args[0]))
				r.Finish("Unknown setting")

				return
			}

			for _, s := range settings {
				sev := status.Good
				if !cfgMgr.Viper.IsSet(s.Key) {
					sev = status.Note
				}

				it := r.Add(secConfig, s.Key, maskValue(s), sev)
				if sev == status.Note {
					it.Why = "Built-in default; not written in the config file."
				}
			}

			r.Finish(countOf(len(settings), "setting", "settings"))
		})
	}

	return cmd
}

func configSetCmd() *cobra.Command {
	var (
		out   outputFlags
		force bool
	)

	cmd := reportCmd("set <setting> [value...]", "Change a setting in config.yaml; asks for the configuration password", cobra.MinimumNArgs(1), &out)
	cmd.Long = `Change a setting in config.yaml and keep the change. The file is checked as a
whole first, so a value that would stop LMD-NG from starting is refused.

A list setting takes every item as its own value, and replaces the whole list;
with no value it empties the list. A secret setting (a password, token or key)
asks for its value at the terminal when none is given, so it stays out of your
shell history.

Quarantined files are locked with quarantine.encryption_key, so changing it is
refused while encrypted files are in quarantine, unless --force is given.`
	cmd.Flags().BoolVar(&force, "force", false, "change quarantine.encryption_key even though quarantined files are locked with the current one")

	const title = "LMD-NG Config Set"

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		key, values := args[0], args[1:]
		fail := func(err error) error { return configFailure(&out, title, key, "not changed", err) }

		secret, err := config.Check(key)
		if err != nil {
			return fail(err)
		}

		file, passFile, err := configPaths()
		if err != nil {
			return fail(err)
		}

		locked := 0

		if strings.EqualFold(strings.TrimSpace(key), encryptionKeySetting) {
			if locked, err = lockedByKey(cfgMgr.GetConfig()); err != nil {
				return fail(err)
			}

			if locked > 0 && !force {
				return fail(hint(lockedWhy(locked), "Restore or remove them first (lmd-ng quarantine list), or run the command again with --force"))
			}
		}

		if err := askPassword("Configuration password: ", passFile); err != nil {
			return fail(err)
		}

		if secret && len(values) == 0 {
			v, err := readSecret("New value for " + key + ": ")
			if err != nil {
				return fail(err)
			}

			values = []string{v}
		}

		ch, err := config.SetValue(file, key, values)
		if err != nil {
			return fail(err)
		}

		return runReport(title, &out, func(r *status.Report, _ *status.Spinner) {
			if !ch.Changed {
				r.Add(secConfig, ch.Key, "already set to this value", status.Note)
				r.Finish(configNothing)

				return
			}

			log.Info("Configuration changed from the command line", "key", ch.Key)

			r.Add(secConfig, ch.Key, changeText(ch), status.Good)

			if locked > 0 {
				it := r.Add("Quarantine", "Locked files", countOf(locked, "file", "files"), status.Warn)
				it.Why = lockedWhy(locked)
				it.Fix = "Keep the old key until they are restored or removed"
			}

			r.Add("Applied", "Running services", "pick the change up by themselves within a few seconds, with no restart", status.Note)
			r.Finish("Setting saved")
		})
	}

	return cmd
}

func lockedWhy(n int) string {
	return countOf(n, "quarantined file is", "quarantined files are") +
		" locked with the current key; once it is changed, restoring needs the current key set back."
}

// sentence capitalises msg and ends it with a full stop.
func sentence(msg string) string {
	if msg == "" {
		return msg
	}

	msg = strings.ToUpper(msg[:1]) + msg[1:]
	if !strings.HasSuffix(msg, ".") {
		msg += "."
	}

	return msg
}

func changeText(ch config.Change) string {
	if ch.Secret {
		return "updated (hidden)"
	}

	show := func(s string) string {
		if s == "" {
			return "(empty)"
		}

		return s
	}

	return show(ch.Old) + " → " + show(ch.New)
}

// configError says what to do about a name, value or file that was refused.
func configError(err error, key string) error {
	switch {
	case errors.Is(err, config.ErrUnknownKey):
		return hint("There is no setting called \""+key+"\". The groups are: "+strings.Join(config.Sections(), ", ")+".", "lmd-ng config get "+config.Sections()[0])

	case errors.Is(err, config.ErrSection):
		return hint("\""+key+"\" is a group of settings. Name one setting in it.", "lmd-ng config get "+key)

	case errors.Is(err, config.ErrInvalidValue):
		return hint(sentence(strings.TrimPrefix(err.Error(), config.ErrInvalidValue.Error()+": ")), "lmd-ng config get "+key)

	case errors.Is(err, fs.ErrPermission):
		return hint("Your account is not allowed to change LMD-NG's settings.", "Run this command with sudo")

	default:
		return err
	}
}

func configSetPasswordCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("set-password", "Set the password that 'config set' asks for", cobra.NoArgs, &out)
	cmd.Long = `Set the configuration password. It is typed twice at a terminal; it cannot be
piped in. Only a hash of it is kept, in the file .lmd-ng-config beside config.yaml.

If a password is already set, use 'config reset-password' to change it.`

	const title = "LMD-NG Config Set Password"

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		fail := func(value string, err error) error { return configFailure(&out, title, "Password", value, err) }

		_, passFile, err := configPaths()
		if err != nil {
			return fail("not set", err)
		}

		if config.PasswordSet(passFile) {
			return fail("not changed", hint("A configuration password is already set.", "sudo lmd-ng config reset-password"))
		}

		pw, err := readNewPassword()
		if err != nil {
			return fail("not set", err)
		}

		if err := config.SetPassword(passFile, pw); err != nil {
			return fail("not set", err)
		}

		log.Info("Configuration password set")

		return runReport(title, &out, func(r *status.Report, _ *status.Spinner) {
			r.Add(secConfig, "Password", "set", status.Good)
			r.Add(secConfig, "Kept in", passFile, status.Note)
			r.Finish("Password set")
		})
	}

	return cmd
}

func configResetPasswordCmd() *cobra.Command {
	var out outputFlags

	cmd := reportCmd("reset-password", "Change the configuration password; asks for the current one first", cobra.NoArgs, &out)
	cmd.Long = `Change the configuration password. The current password is asked first, then the
new one twice, all typed at a terminal.

If the password is forgotten, delete .lmd-ng-config beside config.yaml (this needs
administrator rights) and run 'config set-password' again.`

	const title = "LMD-NG Config Reset Password"

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		fail := func(err error) error { return configFailure(&out, title, "Password", "not changed", err) }

		_, passFile, err := configPaths()
		if err != nil {
			return fail(err)
		}

		if err := askPassword("Current password: ", passFile); err != nil {
			return fail(err)
		}

		pw, err := readNewPassword()
		if err != nil {
			return fail(err)
		}

		if err := config.SetPassword(passFile, pw); err != nil {
			return fail(err)
		}

		log.Info("Configuration password changed")

		return runReport(title, &out, func(r *status.Report, _ *status.Spinner) {
			r.Add(secConfig, "Password", "changed", status.Good)
			r.Finish("Password changed")
		})
	}

	return cmd
}
