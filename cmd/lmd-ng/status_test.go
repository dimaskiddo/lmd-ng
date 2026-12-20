package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/status"
)

const helperArgsVar = "LMDNG_TEST_ARGV"

// TestHelperProcessMain is the entry of the child process that runSubprocess
// starts: it runs main() as the binary would, so a command that ends the
// process with os.Exit can be checked.
func TestHelperProcessMain(t *testing.T) {
	raw := os.Getenv(helperArgsVar)
	if raw == "" {
		t.Skip("only runs as the child of runSubprocess")
	}

	os.Args = append([]string{"lmd-ng"}, strings.Split(raw, "\x1f")...)

	main()
	os.Exit(0)
}

// runSubprocess runs `lmd-ng --config <env> args...` in a child process and
// returns its stdout and exit code.
func (e *cliEnv) runSubprocess(t *testing.T, args ...string) (string, int) {
	t.Helper()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessMain$")
	cmd.Env = append(os.Environ(), helperArgsVar+"="+strings.Join(append([]string{"--config", e.cfgPath}, args...), "\x1f"))

	var stdout bytes.Buffer

	cmd.Stdout = &stdout

	err := cmd.Run()

	var exit *exec.ExitError

	switch {
	case err == nil:
		return stdout.String(), 0

	case errors.As(err, &exit):
		return stdout.String(), exit.ExitCode()

	default:
		t.Fatalf("could not start the child process: %v", err)

		return "", -1
	}
}

func decodeReport(t *testing.T, out string) status.Report {
	t.Helper()

	var r status.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("no JSON report in the output: %v\n%s", err, out)
	}

	return r
}

// freshRTPState writes the state file a running RTP leaves, so status counts
// real-time protection as running.
func (e *cliEnv) freshRTPState(t *testing.T) {
	t.Helper()

	cfg := e.loadConfig(t)

	raw, err := json.Marshal(rtp.State{PID: os.Getpid(), Started: time.Now(), Updated: time.Now(), Backend: "test", WatchedDirs: 3})
	if err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Dir(rtp.StatePath(cfg)), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(rtp.StatePath(cfg), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestStatusWithNothingRunningIsNotProtected(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")

	r, err := env.reportOf(t, "status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}

	if r.Verdict != status.NotProtected {
		t.Errorf("verdict = %q", r.Verdict)
	}

	if it := find(t, r, "Database server"); it.Severity != status.Fail || it.Value != "not running" || it.Fix == "" {
		t.Errorf("Database server = %+v, want a failure with a fix", it)
	}

	if r.ExitCode() != 2 {
		t.Errorf("ExitCode = %d, want 2", r.ExitCode())
	}
}

func TestStatusTextReportNamesTheProblemAndTheFix(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")

	out, err := env.runCLI(t, "status", "--no-color")
	if err != nil {
		t.Fatalf("status: %v", err)
	}

	for _, want := range []string{"Not protected: the database server is not running.", "Database server", "lmd-ng doctor"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report lacks %q:\n%s", want, out)
		}
	}

	if strings.Contains(out, "\x1b[") {
		t.Errorf("--no-color still printed escape codes:\n%s", out)
	}
}

func TestStatusWithAServerAndAProtectorRunning(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")
	env.startDBS(t)
	env.freshRTPState(t)

	r, err := env.reportOf(t, "status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}

	if r.Verdict != status.Protected {
		t.Errorf("verdict = %q: %+v", r.Verdict, r.Items)
	}

	if got := find(t, r, "Database server"); got.Severity != status.Good || !strings.HasPrefix(got.Value, "running") {
		t.Errorf("Database server = %+v", got)
	}

	if got := find(t, r, "Known threats").Value; got != "1 signature loaded" {
		t.Errorf("Known threats = %q", got)
	}
}

func TestStatusCheckExitCodes(t *testing.T) {
	env := newCLIEnv(t, "monitor:\n  paths: [\"/\"]\n")
	env.seedSignature(t, md5Hex("x"), "Some.Signature")

	t.Run("down", func(t *testing.T) {
		out, code := env.runSubprocess(t, "status", "--check", "--json")
		if code != 2 {
			t.Errorf("exit code = %d, want 2\n%s", code, out)
		}

		if r := decodeReport(t, out); r.Verdict != status.NotProtected {
			t.Errorf("verdict = %q", r.Verdict)
		}
	})

	t.Run("worth a look", func(t *testing.T) {
		env.startDBS(t)
		env.freshRTPState(t)

		out, code := env.runSubprocess(t, "status", "--check", "--json")
		r := decodeReport(t, out)

		if r.Verdict != status.Protected {
			t.Fatalf("verdict = %q: %+v", r.Verdict, r.Items)
		}

		if it := find(t, r, "Last update"); it.Value != "never" || it.Severity != status.Warn {
			t.Errorf("Last update = %q (%v), want a warning before the first update", it.Value, it.Severity)
		}

		if want := r.ExitCode(); code != want || want != 1 {
			t.Errorf("exit code = %d, report says %d, want 1", code, want)
		}
	})

	t.Run("updated", func(t *testing.T) {
		env.startDBS(t)
		env.freshRTPState(t)

		if err := os.WriteFile(filepath.Join(env.dir, "sigs", "maldet.sigs.ver"), []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		out, code := env.runSubprocess(t, "status", "--check", "--json")
		r := decodeReport(t, out)

		if it := find(t, r, "Last update"); it.Severity != status.Good {
			t.Errorf("Last update = %q (%v), want good once signatures were installed", it.Value, it.Severity)
		}

		// "Starts at boot" reads this machine's services, so a hard 0 is not promised.
		if want := r.ExitCode(); code != want {
			t.Errorf("exit code = %d, report says %d", code, want)
		}
	})

	t.Run("could not run", func(t *testing.T) {
		bad := &cliEnv{dir: env.dir, cfgPath: filepath.Join(env.dir, "missing.yaml")}

		out, code := bad.runSubprocess(t, "status", "--check", "--json")
		if code != checkFailure {
			t.Errorf("exit code = %d, want %d\n%s", code, checkFailure, out)
		}

		if r := decodeReport(t, out); r.Verdict != status.Failed {
			t.Errorf("verdict = %q, want a failure report", r.Verdict)
		}
	})
}
