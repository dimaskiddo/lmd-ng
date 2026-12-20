package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// cliEnv is one installation in a temp folder that the commands run against.
type cliEnv struct {
	dir     string
	cfgPath string
}

// sigDatName is the signature file that seedSignature writes.
const sigDatName = "md5v2.dat"

// newCLIEnv writes a config for a full install under a temp folder. extra is
// appended to the YAML and may hold more keys or whole groups. The folder also
// holds HOME and the XDG folders, so no command touches the real user.
func newCLIEnv(t *testing.T, extra string) *cliEnv {
	t.Helper()

	dir := t.TempDir()

	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "xdg-data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(dir, "xdg-run"))

	body := "app:\n  base_path: " + dir + "\n" +
		"server:\n  network: unix\n  socket_path: " + filepath.Join(dir, "s.sock") + "\n" +
		"quarantine:\n  enabled: true\n  enable_encryption: true\n  encryption_key: test-key-123\n  max_file_size: 1M\n" +
		"scanner:\n  concurrency_limit: 2\n  max_filesize: 1M\n" + extra

	env := &cliEnv{dir: dir, cfgPath: filepath.Join(dir, "config.yaml")}

	if err := os.WriteFile(env.cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return env
}

// seedSignature installs one MD5 signature, so the commands find signatures
// and do not start the first-run download.
func (e *cliEnv) seedSignature(t *testing.T, md5hex, name string) {
	t.Helper()

	dat := filepath.Join(e.dir, "sigs", "dat")
	if err := os.MkdirAll(dat, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dat, sigDatName), []byte(md5hex+":0:"+name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// file writes a file under the install folder and returns its path.
func (e *cliEnv) file(t *testing.T, rel, content string) string {
	t.Helper()

	p := filepath.Join(e.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return p
}

// runCLI runs `lmd-ng --config <env> args...` in this process with the
// administrator gate open. It returns what the command printed on stdout and
// the error main would have turned into an exit code. The globals the commands
// share are put back when the test ends.
func (e *cliEnv) runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()

	savedCfg, savedFile, savedOut, savedCode, savedGate := cfgMgr, cfgFile, consoleOut, failCode, adminGate
	procs := runtime.GOMAXPROCS(0)

	t.Cleanup(func() {
		cfgMgr, cfgFile, consoleOut, failCode, adminGate = savedCfg, savedFile, savedOut, savedCode, savedGate

		runtime.GOMAXPROCS(procs)
	})

	cfgFile = ""
	failCode = 1
	consoleOut = io.Discard
	adminGate = func() error { return nil }

	root := newRootCmd()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs(append([]string{"--config", e.cfgPath}, args...))

	var err error

	out := captureStdout(t, func() { _, err = root.ExecuteC() })

	return out, err
}

// reportOf runs a command with --json and decodes its report.
func (e *cliEnv) reportOf(t *testing.T, args ...string) (status.Report, error) {
	t.Helper()

	out, err := e.runCLI(t, append(args, "--json")...)

	var r status.Report
	if jerr := json.Unmarshal([]byte(out), &r); jerr != nil {
		t.Fatalf("lmd-ng %s printed no report: %v\n%s", strings.Join(args, " "), jerr, out)
	}

	return r, err
}

// find returns the first report item with this label, or fails the test.
func find(t *testing.T, r status.Report, label string) status.Item {
	t.Helper()

	for _, it := range r.Items {
		if it.Label == label {
			return it
		}
	}

	t.Fatalf("report has no %q item: %+v", label, r.Items)

	return status.Item{}
}

func TestRunCLIPrintsAReportAndRestoresTheGlobals(t *testing.T) {
	env := newCLIEnv(t, "")

	savedMgr, savedGate := cfgMgr, adminGate

	t.Run("run", func(t *testing.T) {
		r, err := env.reportOf(t, "version")
		if err != nil {
			t.Fatalf("version: %v", err)
		}

		if got := find(t, r, "Version").Value; got != version {
			t.Errorf("Version = %q, want %q", got, version)
		}

		if _, err := os.Stat(filepath.Join(env.dir, "certs")); err != nil {
			t.Errorf("the command setup did not create the certs folder: %v", err)
		}
	})

	if cfgMgr != savedMgr || adminGate == nil || savedGate == nil {
		t.Errorf("the shared globals were not put back")
	}
}
