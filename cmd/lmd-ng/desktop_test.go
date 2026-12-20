package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runCLIOut runs a command and returns what it wrote to the command's own
// output, which runCLI discards.
func (e *cliEnv) runCLIOut(t *testing.T, args ...string) (string, error) {
	t.Helper()

	savedCfg, savedFile := cfgMgr, cfgFile

	t.Cleanup(func() { cfgMgr, cfgFile = savedCfg, savedFile })

	cfgFile = ""

	var out bytes.Buffer

	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs(append([]string{"--config", e.cfgPath}, args...))

	_, err := root.ExecuteC()

	return out.String(), err
}

func TestDesktopEnableAndDisableTheAutostartEntry(t *testing.T) {
	env := newCLIEnv(t, "")
	sock := filepath.Join(env.dir, "alerts.sock")

	out, err := env.runCLIOut(t, "desktop", "enable", "--socket", sock)
	if err != nil || !strings.Contains(out, "will start at your next login") {
		t.Fatalf("enable: out %q, err %v", out, err)
	}

	var entry string

	if runtime.GOOS == "linux" {
		matches, _ := filepath.Glob(filepath.Join(env.dir, "xdg-config", "autostart", "*.desktop"))
		if len(matches) != 1 {
			t.Fatalf("autostart entries = %v, want one", matches)
		}

		entry = matches[0]

		body, _ := os.ReadFile(entry)
		if !strings.Contains(string(body), "desktop --socket "+sock) {
			t.Errorf("the entry does not start the agent with the socket:\n%s", body)
		}
	}

	out, err = env.runCLIOut(t, "desktop", "disable")
	if err != nil || !strings.Contains(out, "no longer starts at login") {
		t.Fatalf("disable: out %q, err %v", out, err)
	}

	if runtime.GOOS == "linux" {
		if _, statErr := os.Stat(entry); statErr == nil {
			t.Error("the autostart entry is still there after disable")
		}
	}

	if _, err := env.runCLIOut(t, "desktop", "disable"); err != nil {
		t.Errorf("disable with nothing to remove: %v", err)
	}
}

func TestDesktopSocketComesFromTheFlagOrTheConfigFile(t *testing.T) {
	savedFile := cfgFile

	t.Cleanup(func() { cfgFile = savedFile })

	if got, err := desktopSocket("/run/other.sock"); err != nil || got != "/run/other.sock" {
		t.Errorf("the flag: %q, %v", got, err)
	}

	env := newCLIEnv(t, "notification:\n  desktop:\n    socket_path: "+filepath.Join(t.TempDir(), "feed.sock")+"\n")

	body, _ := os.ReadFile(env.cfgPath)
	want := ""

	for line := range strings.SplitSeq(string(body), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "socket_path: "); ok && strings.HasSuffix(v, "feed.sock") {
			want = v
		}
	}

	cfgFile = env.cfgPath

	if got, err := desktopSocket(""); err != nil || got != want {
		t.Errorf("the config file: %q, %v; want %q", got, err, want)
	}

	cfgFile = filepath.Join(env.dir, "absent.yaml")

	if _, err := desktopSocket(""); err == nil || !strings.Contains(err.Error(), "pass --socket") {
		t.Errorf("an unreadable config: err = %v, want the hint to pass --socket", err)
	}
}

func TestDesktopRefusesArguments(t *testing.T) {
	env := newCLIEnv(t, "")

	for _, args := range [][]string{{"desktop", "extra"}, {"desktop", "enable", "extra"}, {"desktop", "disable", "extra"}} {
		if _, err := env.runCLIOut(t, args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}
