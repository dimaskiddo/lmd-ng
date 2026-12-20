// Package status gathers a plain-language health report of an LMD-NG install.
package status

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/pkg/disinfect"
)

// Severity ranks an item.
type Severity string

const (
	Good Severity = "ok"
	Note Severity = "info"
	Warn Severity = "warn"
	Fail Severity = "fail"
)

// Item is one line of the report.
type Item struct {
	Section  string   `json:"section"`
	Label    string   `json:"label"`
	Value    string   `json:"value"`
	Severity Severity `json:"severity"`
	Why      string   `json:"why,omitempty"`    // what it means, in plain words
	Fix      string   `json:"fix,omitempty"`    // the command that usually fixes it
	Detail   string   `json:"detail,omitempty"` // technical detail, for --verbose
}

// Verdict is the one-word answer.
type Verdict string

const (
	Protected       Verdict = "protected"
	PartlyProtected Verdict = "partly_protected"
	NotProtected    Verdict = "not_protected"

	// Command results, for commands that do something instead of checking.
	Succeeded Verdict = "succeeded"
	Attention Verdict = "attention"
	Failed    Verdict = "failed"
)

// Report is the full result.
type Report struct {
	Verdict   Verdict   `json:"verdict"`
	Headline  string    `json:"headline"`
	Items     []Item    `json:"items"`
	Generated time.Time `json:"generated"`
}

// Add appends an item and returns it for the caller to fill in Why, Fix and Detail.
func (r *Report) Add(section, label, value string, sev Severity) *Item {
	r.Items = append(r.Items, Item{Section: section, Label: label, Value: value, Severity: sev})

	return &r.Items[len(r.Items)-1]
}

// Fail adds a Fail item for err. why says what it means in plain words and fix
// is the command or step that usually helps.
func (r *Report) Fail(section, label, value string, err error, why, fix string) *Item {
	it := r.Add(section, label, value, Fail)
	it.Why, it.Fix = why, fix

	if err != nil {
		it.Detail = err.Error()
	}

	return it
}

// problem adds an item for an error, explained in plain words. what names the
// thing that failed and cmd is the command that ran.
func (r *Report) problem(section, label, value string, sev Severity, err error, what, cmd string) *Item {
	it := r.Add(section, label, value, sev)
	it.Why, it.Fix = explain(err, what, cmd)
	it.Detail = err.Error()

	return it
}

// ServerProblem adds an item for a failure to use the database server. remoteAddr
// is server.remote_address, or empty when the server runs on this host, which
// changes what can be done about it.
func (r *Report) ServerProblem(remoteAddr, section, label, value string, sev Severity, err error, cmd string) *Item {
	if remoteAddr == "" {
		return r.problem(section, label, value, sev, err, dbsName, cmd)
	}

	it := r.Add(section, label, value, sev)
	it.Why, it.Fix = explainRemote(err, remoteAddr)
	it.Detail = err.Error()

	return it
}

// Finish sets the headline and a command verdict from the worst item.
func (r *Report) Finish(headline string) {
	r.Headline, r.Verdict, r.Generated = headline, Succeeded, time.Now()

	for _, it := range r.Items {
		switch it.Severity {
		case Fail:
			r.Verdict = Failed
			return

		case Warn:
			r.Verdict = Attention
		}
	}
}

// ExitCode is 0 when all is well, 1 when something needs a look, 2 when
// protection is down.
func (r Report) ExitCode() int {
	switch {
	case r.Verdict == NotProtected, r.Verdict == PartlyProtected:
		return 2
	}

	for _, it := range r.Items {
		if it.Severity == Warn {
			return 1
		}
	}

	return 0
}

// DBS is the part of the database-server client the report needs.
type DBS interface {
	Ping(ctx context.Context) error
	Status(ctx context.Context) (*protocol.StatusData, error)
}

// ServiceState describes how a component is installed as an OS service.
type ServiceState int

const (
	ServiceNotInstalled ServiceState = iota
	ServiceRunning
	ServiceStopped
	ServiceUnknown // installed, but the state needs administrator rights
)

// Env is everything the report reads. NewEnv wires the real thing; tests
// substitute the pieces.
type Env struct {
	Cfg          *config.Config
	DBS          DBS   // nil when no client could be made
	DBSErr       error // why not
	RTPState     func() (*rtp.State, error)
	Service      func(service.Component) ServiceState
	Quarantined  func(ctx context.Context) (int, error)
	LastUpdate   func() time.Time
	CVDVersion   func(path string) (int, error)
	InotifyLimit func() (int, bool)
	Now          func() time.Time
}

// Collect builds the report. It never fails: a problem becomes an item.
func Collect(ctx context.Context, env Env) Report {
	c := &collector{env: env, ctx: ctx, cmd: "status"}
	c.run()

	return c.report()
}

type collector struct {
	env Env
	ctx context.Context
	cmd string // the command being run, for hints
	r   Report

	dbsUp    bool
	data     *protocol.StatusData
	rtpState *rtp.State
	rtpUp    bool
}

func (c *collector) add(section, label, value string, sev Severity) *Item {
	return c.r.Add(section, label, value, sev)
}

func (c *collector) problem(section, label, value string, sev Severity, err error, what string) {
	if what == dbsName {
		c.r.ServerProblem(c.env.Cfg.Server.RemoteAddress, section, label, value, sev, err, c.cmd)
		return
	}

	c.r.problem(section, label, value, sev, err, what, c.cmd)
}

// dbsName is how the report names the database server in explanations.
const dbsName = "the database server"

func (c *collector) run() {
	c.protection()
	c.signatures()
	c.realtime()
	c.quarantine()
	c.rules()
	c.schedule()
}

func (c *collector) protection() {
	const sec = "Protection"

	switch {
	case c.env.DBS == nil:
		c.problem(sec, "Database server", "cannot be reached", Fail, c.env.DBSErr, dbsName)

	default:
		pingCtx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
		defer cancel()

		if err := c.env.DBS.Ping(pingCtx); err != nil {
			c.problem(sec, "Database server", "not running", Fail, err, dbsName)
			break
		}

		c.dbsUp = true

		statusCtx, cancel2 := context.WithTimeout(c.ctx, 5*time.Second)
		defer cancel2()

		data, err := c.env.DBS.Status(statusCtx)
		if err != nil {
			c.problem(sec, "Database server", "running, but gave no details", Warn, err, dbsName)
			break
		}

		c.data = data
		value := "running"
		if c.env.Cfg.Server.Remote() {
			value += " at " + c.env.Cfg.Server.RemoteAddress
		}

		if data.UptimeSeconds > 0 {
			value += ", up " + humanDuration(time.Duration(data.UptimeSeconds)*time.Second)
		}

		c.add(sec, "Database server", value, Good)
	}

	c.rtpProtection(sec)
	c.services(sec)
}

func (c *collector) rtpProtection(sec string) {
	if len(c.env.Cfg.Monitor.Paths) == 0 {
		c.add(sec, "Real-time protection", "no folders configured to watch", Warn).Fix = "sudo lmd-ng config set monitor.paths <folder> [<folder>...]"
		return
	}

	st, err := c.env.RTPState()

	switch {
	case err == nil && st.Running(c.env.Now()):
		c.rtpState, c.rtpUp = st, true

		if st.Paused {
			it := c.add(sec, "Real-time protection", "paused "+st.PauseText(c.env.Now()), Fail)
			it.Why = "New and changed files are not being checked."
			it.Fix = "sudo lmd-ng rtp resume"

			break
		}

		c.add(sec, "Real-time protection", fmt.Sprintf("running, watching %s", plural(st.WatchedDirs, "folder")), Good)

	case err != nil && !errors.Is(err, fs.ErrNotExist):
		c.problem(sec, "Real-time protection", "state unreadable", Warn, err, "the real-time protector")

	default:
		it := c.add(sec, "Real-time protection", "not running", Fail)
		it.Why = "New and changed files are not being checked as they appear. A scan you start yourself still works."
		it.Fix = "sudo lmd-ng service start rtp (or, without a service: lmd-ng daemon rtp)"
	}
}

func (c *collector) services(sec string) {
	components := []service.Component{service.ComponentDBS, service.ComponentRTP}
	if c.env.Cfg.Server.Remote() {
		components = components[1:]
	}

	for _, comp := range components {
		label := "Starts at boot: " + strings.ToLower(componentName(comp))

		switch c.env.Service(comp) {
		case ServiceRunning:
			c.add(sec, label, "yes", Good)

		case ServiceUnknown:
			c.add(sec, label, "yes (run with sudo to see whether it is running)", Note)

		case ServiceStopped:
			it := c.add(sec, label, "installed, but stopped", Warn)
			it.Why = "It is set up to start at boot, but it is not running now."
			it.Fix = "sudo lmd-ng service start " + string(comp)

		default:
			it := c.add(sec, label, "no", Warn)
			it.Why = "It will not come back after a reboot unless you start it yourself."
			it.Fix = "sudo lmd-ng service install " + string(comp)
		}
	}
}

func (c *collector) signatures() {
	const sec = "Signatures"
	cfg := c.env.Cfg

	updateFix := "lmd-ng update"
	if cfg.Server.Remote() {
		updateFix += " (on the database server)"
	}

	if c.data != nil {
		total := c.data.SignatureCounts["Total"]
		if total == 0 {
			it := c.add(sec, "Known threats", "none loaded", Fail)
			it.Why = "Without signatures nothing can be recognised."
			it.Fix = updateFix
		} else {
			c.add(sec, "Known threats", plural(total, "signature")+" loaded", Good)
		}

		if c.data.WeakSignaturesSkips > 0 {
			c.add(sec, "Too-short pattern signatures skipped", formatInt(c.data.WeakSignaturesSkips), Note).Detail =
				"Pattern signatures with fewer than 8 fixed bytes match unrelated files and are not loaded."
		}
	}

	last := c.env.LastUpdate()

	// The signatures of a remote host are on its database server.
	if cfg.Server.Remote() {
		if c.data == nil || c.data.LastUpdateUnix <= 0 {
			c.remoteClamAV(sec)
			return
		}

		last = time.Unix(c.data.LastUpdateUnix, 0)
	}

	switch age := c.env.Now().Sub(last); {
	case last.IsZero():
		it := c.add(sec, "Last update", "never", Warn)
		it.Why = "Signatures are only as good as their last update."
		it.Fix = updateFix

	case age > 7*24*time.Hour:
		it := c.add(sec, "Last update", humanDuration(age)+" ago", Warn)
		it.Why = "New threats appear every day; these signatures are out of date."
		it.Fix = updateFix

	default:
		c.add(sec, "Last update", humanDuration(age)+" ago", Good)
	}

	if cfg.Server.Remote() {
		c.remoteClamAV(sec)
		return
	}

	if !cfg.Scanner.ClamAVEnabled {
		c.add(sec, "ClamAV signatures", "off (optional)", Note)
		return
	}

	c.clamav(sec)
}

// remoteClamAV reports the ClamAV databases the remote database server loaded.
func (c *collector) remoteClamAV(sec string) {
	if c.data == nil {
		return
	}

	if len(c.data.CVDDatabaseVersions) == 0 {
		c.add(sec, "ClamAV signatures", "off (optional)", Note)
		return
	}

	var versions []string
	for _, name := range slices.Sorted(maps.Keys(c.data.CVDDatabaseVersions)) {
		versions = append(versions, fmt.Sprintf("%s %d", strings.TrimSuffix(name, ".cvd"), c.data.CVDDatabaseVersions[name]))
	}

	c.add(sec, "ClamAV signatures", "on, on the database server ("+strings.Join(versions, ", ")+")", Good)
}

func (c *collector) clamav(sec string) {
	cfg := c.env.Cfg
	dir := cfg.App.ClamAVDir

	var versions []string
	missing := 0

	for _, name := range cfg.Updater.ClamAVDatabases {
		v, err := c.newestVersion(dir, name)
		if err != nil {
			missing++
			continue
		}

		versions = append(versions, fmt.Sprintf("%s %d", strings.TrimSuffix(name, ".cvd"), v))
	}

	if len(versions) == 0 {
		it := c.add(sec, "ClamAV signatures", "turned on, but not downloaded", Warn)
		it.Why = "ClamAV is enabled in the config, but its databases are missing, so it checks nothing yet."
		it.Fix = "lmd-ng update"

		return
	}

	value := "on (" + strings.Join(versions, ", ") + ")"
	if missing > 0 {
		it := c.add(sec, "ClamAV signatures", value, Warn)
		it.Why = fmt.Sprintf("%s missing.", plural(missing, "ClamAV database is", "ClamAV databases are"))
		it.Fix = "lmd-ng update"

		return
	}

	c.add(sec, "ClamAV signatures", value, Good)
}

// newestVersion reads the version of a database, or of its .cld twin that
// freshclam leaves after an incremental update when that one is newer; the
// signature engine loads the newer of the two.
func (c *collector) newestVersion(dir, name string) (int, error) {
	best, bestErr := c.env.CVDVersion(filepath.Join(dir, name))

	ext := filepath.Ext(name)
	twin := strings.TrimSuffix(name, ext)

	switch strings.ToLower(ext) {
	case ".cvd":
		twin += ".cld"
	case ".cld":
		twin += ".cvd"
	default:
		return best, bestErr
	}

	if v, err := c.env.CVDVersion(filepath.Join(dir, twin)); err == nil && (bestErr != nil || v > best) {
		return v, nil
	}

	return best, bestErr
}

func (c *collector) realtime() {
	const sec = "Real-time protection"

	if !c.rtpUp {
		return
	}

	st := c.rtpState

	c.add(sec, "Files checked", fmt.Sprintf("%s (running for %s)", formatInt(int(st.Scans)), humanDuration(c.env.Now().Sub(st.Started))), Good)
	c.add(sec, "Detections", formatInt(int(st.Detections)), Note)

	if st.Queued > 0 {
		c.add(sec, "Waiting to be checked", formatInt(st.Queued), Note)
	}

	if st.Dropped > 0 {
		it := c.add(sec, "Missed file events", formatInt(int(st.Dropped)), Warn)
		it.Why = "Files were changing faster than they could be checked, and some were skipped."
		it.Fix = "sudo lmd-ng config set monitor.max_pending <number> (or scanner.concurrency_limit)"
	}

	if limit, ok := c.env.InotifyLimit(); ok && st.Backend == "inotify" && limit > 0 && st.WatchedDirs*10 >= limit*8 {
		it := c.add(sec, "Folder watch limit", fmt.Sprintf("%s of %s used", formatInt(st.WatchedDirs), formatInt(limit)), Warn)
		it.Why = "The system limits how many folders can be watched. Folders past the limit are not watched."
		it.Fix = "sudo sysctl fs.inotify.max_user_watches=524288"
	}
}

func (c *collector) quarantine() {
	const sec = "Quarantine"
	cfg := c.env.Cfg

	if !cfg.Quarantine.Enabled {
		it := c.add(sec, "Quarantine", "turned off", Warn)
		it.Why = "Threats are reported but left where they are."
		it.Fix = "sudo lmd-ng config set quarantine.enabled true"

		if cfg.Quarantine.Clean {
			it := c.add(sec, "Cleaning", "needs quarantine", Warn)
			it.Why = "Cleaning keeps the infected original in quarantine, so it does nothing while quarantine is off."
			it.Fix = "sudo lmd-ng config set quarantine.enabled true"
		}

		return
	}

	n, err := c.env.Quarantined(c.ctx)
	if err != nil {
		c.problem(sec, "Quarantined files", "cannot be listed", Warn, err, "the quarantine folder")
	} else {
		c.add(sec, "Quarantined files", plural(n, "file"), Good)
	}

	if cfg.Quarantine.EnableEncryption && cfg.Quarantine.EncryptionKey == config.DefaultEncryptionKey {
		it := c.add(sec, "Quarantine encryption key", "still the example key", Warn)
		it.Why = "Anyone who knows the example key can unlock quarantined malware."
		it.Fix = "sudo lmd-ng config set quarantine.encryption_key (the key is asked for at the terminal)"
	}

	if cfg.Quarantine.Clean {
		c.cleaning()
	}
}

func (c *collector) cleaning() {
	const sec = "Quarantine"

	cfg := c.env.Cfg

	if !scanner.CleanCheckable(cfg) {
		it := c.add(sec, "Cleaning", "on, but pattern checks are off in the quarantine folder", Warn)
		it.Why = "A cleaned copy is checked in the quarantine folder, so it could not be verified. Files are handled as before."
		it.Fix = "See lmd-ng config get scanner.heuristic_exclude_paths and scanner.hash_allowlist_paths, then set each again without the quarantine folder: sudo lmd-ng config set <setting> <folder>..."

		return
	}

	rules, err := disinfect.Load(cfg.CleanRulesDir())
	if err != nil {
		it := c.add(sec, "Cleaning", "on, but the cleaner rules cannot be read", Warn)
		it.Why = err.Error()
		it.Fix = "Check the permissions of " + cfg.CleanRulesDir()

		return
	}

	skipped := rules.Skipped()

	switch {
	case rules.Len() == 0:
		it := c.add(sec, "Cleaning", "on, but there are no cleaner rules", Warn)
		it.Why = "Files are handled as before until the rules are downloaded."
		it.Fix = "Run: lmd-ng update"

	case len(skipped) > 0:
		it := c.add(sec, "Cleaning", "on, "+plural(rules.Len(), "rule")+", "+strings.Join(skipped, ", ")+" cannot be used", Warn)
		it.Why = "These rules use sed features that cannot be applied exactly, so their files are handled as before."
		it.Fix = "Rewrite them with s/RE/TEXT/, /RE/d or /RE/,/RE/d only"

	default:
		c.add(sec, "Cleaning", "on, "+plural(rules.Len(), "rule"), Good)
	}
}

func (c *collector) rules() {
	const sec = "Scanning rules"
	cfg := c.env.Cfg

	if cfg.Scanner.Archive.Enabled {
		value := "on (zip, tar, gz, bz2, xz, 7z, rar); password-protected archives are skipped"
		if c.data != nil && c.data.ArchivesScanned > 0 {
			value = fmt.Sprintf("on, %s opened", plural(int(c.data.ArchivesScanned), "archive"))
		}

		it := c.add(sec, "Archives", value, Good)

		if c.data != nil && c.data.ArchivesPartial > 0 {
			it.Detail = fmt.Sprintf("%s only partly scanned because a safety limit was reached.", plural(int(c.data.ArchivesPartial), "archive was", "archives were"))
		}
	} else {
		c.add(sec, "Archives", "not opened (turned off)", Note)
	}

	action := "reported, files are left alone"
	if cfg.Scanner.HeuristicAction == "quarantine" {
		action = "quarantined"
	}

	c.add(sec, "Pattern-based matches", action, Note)

	if n := len(cfg.Scanner.HeuristicExcludePaths); n > 0 {
		c.add(sec, "Trusted folders", fmt.Sprintf("%s (Wine, Steam and similar: only exact-match signatures apply)", plural(n, "pattern")), Note)
	}

	if c.data != nil && (c.data.AllowedFiles > 0 || c.data.AllowedSignatures > 0) {
		c.add(sec, "Allowed by you", fmt.Sprintf("%s, %s", plural(c.data.AllowedFiles, "file"), plural(c.data.AllowedSignatures, "signature")), Note)
	}

	if c.data != nil && c.data.CacheHits > 0 {
		pct := 100 * c.data.CacheHits / (c.data.CacheHits + c.data.CacheMisses)
		c.add(sec, "Unchanged files skipped", fmt.Sprintf("%d%% of lookups", pct), Note)
	}
}

func (c *collector) schedule() {
	const sec = "Schedule"
	cfg := c.env.Cfg

	if cfg.Server.Remote() {
		c.add(sec, "Signature updates", "done on the database server", Note)
	} else {
		c.add(sec, "Signature updates", orOff(cfg.Scheduler.UpdateInterval), Note)
	}

	c.add(sec, "Full scans", orOff(cfg.Scheduler.ScanInterval), Note)

	ready, incomplete := notifier.Channels(&cfg.Notification)

	if len(incomplete) > 0 {
		it := c.add(sec, "Alerts", strings.Join(incomplete, ", ")+" turned on but not fully set up", Warn)
		it.Why = "Alerts through " + strings.Join(incomplete, ", ") + " are not sent until the missing token, address or webhook is filled in."
		it.Fix = "See lmd-ng config get notification, fill in what is missing with sudo lmd-ng config set notification.<channel>.<setting> <value>, then run: lmd-ng doctor --test-notify"
	}

	if len(ready) == 0 {
		if len(incomplete) == 0 {
			c.add(sec, "Alerts sent to", "nowhere (optional; see the notification settings)", Note)
		}

		return
	}

	c.add(sec, "Alerts sent to", strings.Join(ready, ", "), Good)
}

func (c *collector) report() Report {
	r := c.r
	r.Generated = c.env.Now()

	fails, warns := 0, 0

	for _, it := range r.Items {
		switch it.Severity {
		case Fail:
			fails++
		case Warn:
			warns++
		}
	}

	switch {
	case !c.dbsUp:
		r.Verdict, r.Headline = NotProtected, "Not protected: the database server is not running."

	case fails > 0:
		r.Verdict, r.Headline = PartlyProtected, fmt.Sprintf("Partly protected: %s attention.", plural(fails, "thing needs", "things need"))

	case warns > 0:
		r.Verdict, r.Headline = Protected, fmt.Sprintf("Protected. %s worth a look.", capitalize(plural(warns, "thing is", "things are")))

	default:
		r.Verdict, r.Headline = Protected, "Protected. Everything is working."
	}

	return r
}
