//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

const testPassword = "correct horse battery"

// typeAtTerminal makes standard input a pseudo-terminal that has these lines
// typed at it, so the commands read a password the way a person gives it.
func typeAtTerminal(t *testing.T, lines ...string) {
	t.Helper()

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}

	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("cannot unlock the pseudo-terminal: %v", err)
	}

	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skipf("cannot name the pseudo-terminal: %v", err)
	}

	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open the pseudo-terminal: %v", err)
	}

	saved := os.Stdin
	os.Stdin = slave

	t.Cleanup(func() {
		os.Stdin = saved

		slave.Close()
		master.Close()
	})

	if _, err := master.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
}

func withPassword(t *testing.T, env *cliEnv) {
	t.Helper()

	if err := config.SetPassword(config.PasswordFile(env.cfgPath), testPassword); err != nil {
		t.Fatal(err)
	}
}

func TestConfigSetChangesTheFileAfterTheRightPassword(t *testing.T) {
	env := newCLIEnv(t, "logging:\n  level: info\n")
	withPassword(t, env)
	typeAtTerminal(t, testPassword)

	r, err := env.reportOf(t, "config", "set", "logging.level", "debug")
	if err != nil {
		t.Fatalf("set: %v, %+v", err, r.Items)
	}

	if got := find(t, r, "logging.level").Value; got != "info → debug" {
		t.Errorf("change = %q", got)
	}

	body, _ := os.ReadFile(env.cfgPath)
	if !strings.Contains(string(body), "level: debug") || strings.Contains(string(body), "level: info") {
		t.Errorf("config.yaml:\n%s", body)
	}

	typeAtTerminal(t, testPassword)

	if r, err := env.reportOf(t, "config", "set", "logging.level", "debug"); err != nil || find(t, r, "logging.level").Value != "already set to this value" {
		t.Errorf("the same value again: %v, %+v", err, r.Items)
	}
}

func TestConfigSetWithAWrongPasswordChangesNothing(t *testing.T) {
	env := newCLIEnv(t, "logging:\n  level: info\n")
	withPassword(t, env)

	before, _ := os.ReadFile(env.cfgPath)

	typeAtTerminal(t, "not the password")

	r, err := env.reportOf(t, "config", "set", "logging.level", "debug")
	if !errors.Is(err, errReported) || !strings.Contains(find(t, r, "logging.level").Why, "password is wrong") {
		t.Fatalf("err = %v, items %+v", err, r.Items)
	}

	if after, _ := os.ReadFile(env.cfgPath); string(after) != string(before) {
		t.Errorf("config.yaml changed:\n%s", after)
	}
}

func TestConfigSetRefusesAnInvalidValueAndLeavesTheFileAlone(t *testing.T) {
	env := newCLIEnv(t, "logging:\n  level: info\n")
	withPassword(t, env)

	before, _ := os.ReadFile(env.cfgPath)

	typeAtTerminal(t, testPassword)

	r, err := env.reportOf(t, "config", "set", "scanner.concurrency_limit", "many")
	if !errors.Is(err, errReported) || r.Verdict != status.Failed {
		t.Fatalf("err = %v, items %+v; want a refusal", err, r.Items)
	}

	if it := find(t, r, "scanner.concurrency_limit"); it.Fix != "lmd-ng config get scanner.concurrency_limit" {
		t.Errorf("the refusal is not the invalid value one: %+v", it)
	}

	if after, _ := os.ReadFile(env.cfgPath); string(after) != string(before) {
		t.Errorf("config.yaml changed:\n%s", after)
	}
}

func TestConfigSetOfASecretAsksForItAtTheTerminal(t *testing.T) {
	env := newCLIEnv(t, "notification:\n  telegram:\n    bot_token: old\n")
	withPassword(t, env)
	typeAtTerminal(t, testPassword, "tok-1234567")

	r, err := env.reportOf(t, "config", "set", "notification.telegram.bot_token")
	if err != nil {
		t.Fatalf("set: %v, %+v", err, r.Items)
	}

	if got := find(t, r, "notification.telegram.bot_token").Value; got != "updated (hidden)" {
		t.Errorf("the report shows %q", got)
	}

	if body, _ := os.ReadFile(env.cfgPath); !strings.Contains(string(body), "tok-1234567") {
		t.Errorf("the token was not written:\n%s", body)
	}
}

func TestConfigSetOfTheEncryptionKeyWithLockedFilesNeedsForce(t *testing.T) {
	env := newCLIEnv(t, "")
	withPassword(t, env)

	quarantineInEnv(t, env)

	typeAtTerminal(t, testPassword)

	r, err := env.reportOf(t, "config", "set", "quarantine.encryption_key", "new-key-456", "--force")
	if err != nil {
		t.Fatalf("set --force: %v, %+v", err, r.Items)
	}

	if got := find(t, r, "Locked files").Value; got != "1 file" {
		t.Errorf("locked files = %q", got)
	}
}

func TestConfigSetAndResetPasswordAtATerminal(t *testing.T) {
	env := newCLIEnv(t, "")
	passFile := config.PasswordFile(env.cfgPath)

	typeAtTerminal(t, "short", "short")

	if _, err := env.reportOf(t, "config", "set-password"); !errors.Is(err, errReported) || config.PasswordSet(passFile) {
		t.Fatalf("a short password: err = %v, set = %v", err, config.PasswordSet(passFile))
	}

	typeAtTerminal(t, testPassword, "something else entirely")

	if _, err := env.reportOf(t, "config", "set-password"); !errors.Is(err, errReported) || config.PasswordSet(passFile) {
		t.Fatalf("two different passwords: err = %v, set = %v", err, config.PasswordSet(passFile))
	}

	typeAtTerminal(t, testPassword, testPassword)

	if r, err := env.reportOf(t, "config", "set-password"); err != nil || find(t, r, "Kept in").Value != passFile {
		t.Fatalf("set-password: %v, %+v", err, r.Items)
	}

	rec, err := config.LoadPassword(passFile)
	if err != nil || rec.Check(testPassword) != nil {
		t.Fatalf("the stored record does not accept the password: %v", err)
	}

	typeAtTerminal(t, "wrong wrong wrong wrong")

	if _, err := env.reportOf(t, "config", "reset-password"); !errors.Is(err, errReported) {
		t.Fatalf("reset with a wrong current password: %v", err)
	}

	const next = "another long password"

	typeAtTerminal(t, testPassword, next, next)

	if r, err := env.reportOf(t, "config", "reset-password"); err != nil || r.Headline != "Password changed" {
		t.Fatalf("reset-password: %v, %+v", err, r.Items)
	}

	rec, _ = config.LoadPassword(passFile)
	if rec.Check(next) != nil || rec.Check(testPassword) == nil {
		t.Error("the old password still works or the new one does not")
	}
}
