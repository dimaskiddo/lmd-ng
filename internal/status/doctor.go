package status

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// DoctorEnv is what the extra, active checks of `lmd-ng doctor` use.
type DoctorEnv struct {
	ConfigFile string // the file in use, or "" for built-in defaults
	// ConfigPassword is whether `lmd-ng config set` has a password to ask for.
	ConfigPassword bool
	// ProbeScan scans a harmless file through the database server and returns
	// how long it took.
	ProbeScan func(ctx context.Context) (time.Duration, error)
	// FreeBytes reports free disk space at a path; nil uses the real disk.
	FreeBytes func(path string) (uint64, bool)
	// SendTest sends one test message to the configured alert channels; nil
	// when the user did not ask for it.
	SendTest func(ctx context.Context) error
}

// Doctor runs the status checks plus the active ones: it writes, connects and
// scans a little, to prove the setup works rather than only look at it.
func Doctor(ctx context.Context, env Env, doc DoctorEnv) Report {
	c := &collector{env: env, ctx: ctx, cmd: "doctor"}
	c.run()

	d := &doctor{c: c, doc: doc}
	d.checks()

	return c.report()
}

type doctor struct {
	c   *collector
	doc DoctorEnv
}

func (d *doctor) checks() {
	const sec = "Checks"
	cfg := d.c.env.Cfg

	if d.doc.ConfigFile == "" {
		d.c.add(sec, "Config file", "none found; using built-in defaults", Note)
	} else {
		d.c.add(sec, "Config file", d.doc.ConfigFile, Good)

		if info, err := os.Stat(d.doc.ConfigFile); err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
			it := d.c.add(sec, "Config file access", "other users can change it", Warn)
			it.Why = "Running services apply a changed config file by themselves."
			it.Fix = "sudo chmod go-w " + d.doc.ConfigFile
		}

		if d.doc.ConfigPassword {
			d.c.add(sec, "Config changes", "'lmd-ng config set' is protected by a password", Good)
		} else {
			d.c.add(sec, "Config changes", "no password set; to use 'lmd-ng config set', run: sudo lmd-ng config set-password", Note)
		}
	}

	for _, dir := range []struct{ label, path string }{
		{"Base folder", cfg.App.BasePath},
		{"Quarantine folder", cfg.Quarantine.Path},
		{"Signatures folder", cfg.App.SignaturesDir},
	} {
		d.writable(sec, dir.label, dir.path)
	}

	d.certificates(sec)
	d.diskSpace(sec)
	d.probeScan(sec)
	d.testAlerts(sec)
}

func (d *doctor) writable(sec, label, dir string) {
	if dir == "" {
		return
	}

	f, err := os.CreateTemp(dir, ".doctor-*")
	if err != nil {
		it := d.c.add(sec, label, "cannot write to "+dir, Warn)
		it.Why, it.Fix = explainFolder(err, dir, d.c.cmd)
		it.Detail = err.Error()

		return
	}

	f.Close()

	if err := os.Remove(f.Name()); err != nil {
		it := d.c.add(sec, label, "left a test file behind in "+dir, Warn)
		it.Why, it.Fix = explainFolder(err, dir, d.c.cmd)
		it.Detail = err.Error()

		return
	}

	d.c.add(sec, label, dir+" is writable", Good)
}

// certificates checks the files that secure the link between LMD-NG's parts.
func (d *doctor) certificates(sec string) {
	cfg := d.c.env.Cfg

	// A host that uses a database server elsewhere holds the client side of
	// the pair, issued by that server.
	certFile, keyFile, caFile := protocol.ServerCertPaths(cfg)
	names := [3]string{"Server certificate", "Server key", "Certificate authority"}
	who := "the database server"
	missingWhy := "Without it the database server and its clients cannot trust each other."
	missingFix := "Run as administrator so LMD-NG can create it: sudo lmd-ng doctor, then restart the service"

	if cfg.Server.Remote() {
		certFile, keyFile, caFile = protocol.ClientCertPaths(cfg)
		names = [3]string{"Client certificate", "Client key", "Certificate authority"}
		who = "this machine"
		missingWhy = "Without it the database server at " + cfg.Server.RemoteAddress + " will not talk to this machine."
		missingFix = "On the database server run 'lmd-ng cert issue <name>' and copy ca.crt, client.crt and client.key into " + cfg.Server.TLS.CertsDir
	}

	for i, path := range [3]string{certFile, keyFile, caFile} {
		if _, err := os.Stat(path); err != nil {
			it := d.c.add(sec, names[i], "missing: "+path, Warn)
			it.Why, it.Fix, it.Detail = missingWhy, missingFix, err.Error()

			return
		}
	}

	if info, err := os.Stat(keyFile); err == nil && util.IsGroupOrWorldAccessible(info) {
		it := d.c.add(sec, names[1], "readable by other users", Warn)
		it.Why = "Anyone who can read the key could pose as " + who + "."
		it.Fix = "sudo chmod 600 " + keyFile

		return
	}

	d.c.add(sec, "Certificates", "present and protected", Good)
}

func (d *doctor) diskSpace(sec string) {
	cfg := d.c.env.Cfg

	free, ok := freeBytes(cfg.Quarantine.Path)
	if d.doc.FreeBytes != nil {
		free, ok = d.doc.FreeBytes(cfg.Quarantine.Path)
	}

	if !ok {
		return
	}

	need := uint64(500 << 20)
	if v, err := util.ParseSizeString(cfg.Quarantine.MaxFileSize); err == nil && uint64(v)*2 > need { //nolint:gosec // v >= 0
		need = uint64(v) * 2
	}

	value := fmt.Sprintf("%s free", humanBytes(free))
	if free < need {
		it := d.c.add(sec, "Space for quarantine", value, Warn)
		it.Why = "Quarantine needs room for the largest file it may hold, plus working space."
		it.Fix = "Free some space, or move quarantine to a bigger disk: sudo lmd-ng config set app.quarantine_dir <folder>"

		return
	}

	d.c.add(sec, "Space for quarantine", value, Good)
}

func (d *doctor) probeScan(sec string) {
	if !d.c.dbsUp || d.doc.ProbeScan == nil {
		return
	}

	took, err := d.doc.ProbeScan(d.c.ctx)
	if err != nil {
		d.c.problem(sec, "Test scan", "failed", Fail, err, dbsName)
		return
	}

	d.c.add(sec, "Test scan", fmt.Sprintf("a harmless file was checked in %d ms", took.Milliseconds()), Good)
}

func (d *doctor) testAlerts(sec string) {
	if d.doc.SendTest == nil {
		d.c.add(sec, "Alerts", "not tested (add --test-notify to send a test message)", Note)
		return
	}

	ready, _ := notifier.Channels(&d.c.env.Cfg.Notification)

	// Desktop popups are shown by the running daemon, which this command is not.
	desktop := slices.Contains(ready, "Desktop")
	ready = slices.DeleteFunc(ready, func(name string) bool { return name == "Desktop" })

	if len(ready) == 0 && desktop {
		d.c.add(sec, "Alerts", "only desktop popups are set up; they come from the running daemon, so there is nothing to test here", Note)
		return
	}

	if len(ready) == 0 {
		it := d.c.add(sec, "Alerts", "no alert channel is set up, so no test message was sent", Warn)
		it.Why = "Detections would only be written to the log."
		it.Fix = "sudo lmd-ng config set notification.<channel>.enabled true (email, telegram, discord or slack), fill in its other settings (see: lmd-ng config get notification), then run: lmd-ng doctor --test-notify"

		return
	}

	if err := d.doc.SendTest(d.c.ctx); err != nil {
		it := d.c.add(sec, "Alerts", "the test message was not delivered", Warn)
		it.Why = "Alerts about detections would not reach you."
		it.Fix = "Check the settings with: lmd-ng config get notification (tokens, addresses, passwords)"
		it.Detail = err.Error()

		return
	}

	d.c.add(sec, "Alerts", "test message sent; check your channels", Good)
}

func humanBytes(n uint64) string {
	const unit = 1024

	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}

	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
