package main

import (
	"errors"
	"os"
	"testing"

	"github.com/spf13/cobra"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestGateNeedsAdminRightsBeforeAnythingElse(t *testing.T) {
	asked := false

	err := checkGate(func() error { return errors.New("not root") }, func(string, string) error { asked = true; return nil })

	if !errors.Is(err, errNeedAdmin) || asked {
		t.Errorf("err = %v, asked = %v; want the administrator refusal and no prompt", err, asked)
	}
}

func TestGateAsksForThePasswordOnlyWhenOneIsSet(t *testing.T) {
	cfgPath := useConfig(t, "app:\n  base_path: {dir}\n")
	root := func() error { return nil }

	var prompted string

	ask := func(_, passFile string) error { prompted = passFile; return nil }

	if err := checkGate(root, ask); err != nil || prompted != "" {
		t.Fatalf("no password is set: err = %v, prompted = %q; want no prompt", err, prompted)
	}

	passFile := config.PasswordFile(cfgPath)
	if err := config.SetPassword(passFile, "correct horse battery"); err != nil {
		t.Fatal(err)
	}

	if err := checkGate(root, ask); err != nil || prompted != passFile {
		t.Fatalf("a password is set: err = %v, prompted = %q; want a prompt for %s", err, prompted, passFile)
	}

	wrong := errors.New("wrong")
	if err := checkGate(root, func(string, string) error { return wrong }); !errors.Is(err, wrong) {
		t.Errorf("err = %v, want the refused password to stop the command", err)
	}
}

func TestGateRefusesAPasswordThatIsPiped(t *testing.T) {
	cfgPath := useConfig(t, "app:\n  base_path: {dir}\n")

	if err := config.SetPassword(config.PasswordFile(cfgPath), "correct horse battery"); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	defer r.Close()
	defer w.Close()

	if _, err := w.WriteString("correct horse battery\n"); err != nil {
		t.Fatal(err)
	}

	saved := os.Stdin
	os.Stdin = r

	defer func() { os.Stdin = saved }()

	if err := checkGate(func() error { return nil }, askPassword); !errors.Is(err, errNotTerminal) {
		t.Fatalf("err = %v, want a piped password refused", err)
	}
}

// refuseAdmin makes every gate refuse and counts how often it was asked.
func refuseAdmin(t *testing.T) *int {
	t.Helper()

	saved := adminGate
	calls := new(int)

	adminGate = func() error { *calls++; return errNeedAdmin }

	t.Cleanup(func() { adminGate = saved })

	return calls
}

// allowAdmin makes every gate pass, for tests of what a command does after it.
func allowAdmin(t *testing.T) {
	t.Helper()

	saved := adminGate
	adminGate = func() error { return nil }

	t.Cleanup(func() { adminGate = saved })
}

// The leaves of these groups are either gated (tested below) or listed here as
// read-only, so a new subcommand cannot be added without choosing.
func TestEveryLeafOfTheProtectionGroupsIsClassified(t *testing.T) {
	gated := map[string]bool{
		"allow file": true, "allow signature": true, "allow burst": true, "allow remove": true,
		"quarantine restore": true, "quarantine remove": true, "rtp pause": true, "rtp resume": true,
		"service install": true, "service uninstall": true, "service start": true, "service stop": true,
		"service restart": true,
	}
	readOnly := map[string]bool{"allow list": true, "quarantine list": true, "quarantine add": true}

	for _, group := range []*cobra.Command{allowCmd(), quarantineCmd(), serviceCmd(), rtpControlCmd()} {
		for _, leaf := range group.Commands() {
			if name := group.Name() + " " + leaf.Name(); !gated[name] && !readOnly[name] {
				t.Errorf("%q is neither gated nor listed as read-only", name)
			}
		}
	}
}

func TestEveryCommandThatChangesProtectionIsGated(t *testing.T) {
	service := serviceCmd()

	sub := func(name string) *cobra.Command {
		c, _, err := service.Find([]string{name})
		if err != nil {
			t.Fatal(err)
		}

		return c
	}

	removeForced := quarantineRemoveCmd()
	if err := removeForced.Flags().Set("force", "true"); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		cmd  *cobra.Command
		args []string
	}{
		"allow file":         {allowFileCmd(), []string{"/x"}},
		"allow signature":    {allowSignatureCmd(), []string{"sig"}},
		"allow burst":        {allowBurstCmd(), []string{"/x"}},
		"allow remove":       {allowRemoveCmd(), []string{"id"}},
		"quarantine restore": {quarantineRestoreCmd(), []string{"id"}},
		"quarantine remove":  {removeForced, []string{"id"}},
		"upgrade":            {upgradeCmd(), nil},
		"rtp pause":          {rtpPauseCmd(), nil},
		"rtp resume":         {rtpResumeCmd(), nil},
		"service install":    {sub("install"), nil},
		"service uninstall":  {sub("uninstall"), nil},
		"service start":      {sub("start"), nil},
		"service stop":       {sub("stop"), nil},
		"service restart":    {sub("restart"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			calls := refuseAdmin(t)

			if err := tc.cmd.Flags().Set("json", "true"); err != nil {
				t.Fatal(err)
			}

			var err error

			out := captureStdout(t, func() { err = tc.cmd.RunE(tc.cmd, tc.args) })

			if !errors.Is(err, errReported) || *calls != 1 {
				t.Errorf("err = %v, gate asked %d times; want the refusal reported once", err, *calls)
			}

			if out == "" {
				t.Error("the refusal was not shown")
			}
		})
	}
}

func TestQuarantineRemoveWithoutForceAsksNoPassword(t *testing.T) {
	useConfig(t, "app:\n  base_path: {dir}\n")

	calls := refuseAdmin(t)
	cmd := quarantineRemoveCmd()

	if err := cmd.Flags().Set("json", "true"); err != nil {
		t.Fatal(err)
	}

	var err error

	captureStdout(t, func() { err = cmd.RunE(cmd, []string{"id"}) })

	if !errors.Is(err, errReported) || *calls != 0 {
		t.Errorf("err = %v, gate asked %d times; want a plain refusal to delete and no prompt", err, *calls)
	}
}

func TestPauseNeedsATimeLongerThanZero(t *testing.T) {
	calls := refuseAdmin(t)

	for _, d := range []string{"0s", "-5m"} {
		cmd := rtpPauseCmd()

		if err := cmd.Flags().Set("for", d); err != nil {
			t.Fatal(err)
		}

		var usage usageError

		if err := cmd.RunE(cmd, nil); !errors.As(err, &usage) {
			t.Errorf("--for %s: err = %v, want a usage error", d, err)
		}
	}

	if *calls != 0 {
		t.Error("a mistyped command must not ask for a password")
	}
}
