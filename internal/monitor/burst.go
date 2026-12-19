package monitor

import (
	"bytes"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	// A file seen created this recently is new, not an existing document rewritten.
	createdMemory = 5 * time.Minute
	maxCreated    = 100000
	pruneInterval = 5 * time.Second

	// maxRenameKinds bounds how many different new endings are tracked at once.
	maxRenameKinds = 64

	// sampleBudget bounds how many files per second are opened to look at
	// their content, so a huge burst costs next to nothing.
	sampleBudget = 20
	sampleBytes  = 4096

	// After a package manager was seen working, the check stays quiet this long.
	pkgGrace = 10 * time.Minute

	alertCooldown = time.Hour
	maxSamples    = 5

	// entropyLimit is bits per byte above which text is almost surely encrypted
	// or compressed: ordinary text stays below about 5.
	entropyLimit = 7.5
)

// BurstAlert is what the detector reports.
type BurstAlert struct {
	Count   int
	Dirs    int
	Root    string   // common parent of the changed files
	Samples []string // a few of the changed files
	Kind    string   // "content" or "rename"
}

type burstEvent struct {
	at   time.Time
	dir  string
	name string
	key  string // rename suffix, for rename events
}

// burstDetector spots many existing documents being rewritten with content
// that no longer fits their type, or being renamed to one new suffix. Either
// alone is common (updates, backups); together with many folders it is not.
type burstDetector struct {
	mode      string
	threshold int
	window    time.Duration
	minDirs   int
	excluded  *util.PathMatcher

	now     func() time.Time
	read    func(path string) (head []byte, size int64, err error)
	pkgBusy func() bool
	extra   func() *util.PathMatcher // paths the user added with `allow burst`
	alert   func(BurstAlert)

	mu          sync.Mutex
	created     map[string]time.Time
	lastPrune   time.Time
	events      []burstEvent
	renames     map[string][]burstEvent // by new ending, so each list is one pattern
	lastAlert   time.Time
	lastPkg     time.Time
	lastPkgChk  time.Time
	sampleSec   int64
	sampleCount int
}

func newBurstDetector(c config.BurstConfig, alert func(BurstAlert)) *burstDetector {
	window, _ := time.ParseDuration(c.Window)
	excluded, _ := util.NewPathMatcher(c.ExcludePaths)

	return &burstDetector{
		mode: c.Mode, threshold: c.Threshold, window: window, minDirs: c.MinDirs, excluded: excluded,
		now: time.Now, read: readHead, pkgBusy: packageManagerBusy, alert: alert,
		created: make(map[string]time.Time),
		renames: make(map[string][]burstEvent),
	}
}

func (b *burstDetector) enabled() bool { return b != nil && b.mode != "off" }

// noteCreated records that path is a new file.
func (b *burstDetector) noteCreated(path string) {
	if !b.enabled() || b.skip(path) {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now()

	// A full map is pruned at most every few seconds: pruning on every create
	// would turn a mass extraction into quadratic work on the event loop.
	if len(b.created) >= maxCreated && now.Sub(b.lastPrune) >= pruneInterval {
		b.lastPrune = now

		for p, at := range b.created {
			if now.Sub(at) > createdMemory {
				delete(b.created, p)
			}
		}
	}

	if len(b.created) < maxCreated {
		b.created[path] = now
	}
}

// observe is called for a file that finished changing.
func (b *burstDetector) observe(path string) {
	if !b.enabled() || b.skip(path) {
		return
	}

	b.mu.Lock()
	now := b.now()

	if at, ok := b.created[path]; ok && now.Sub(at) < createdMemory {
		b.mu.Unlock()
		return
	}

	if !b.takeSample(now) {
		b.mu.Unlock()
		return
	}

	b.mu.Unlock()

	head, size, err := b.read(path)
	if err != nil || size == 0 || !suspicious(path, head) {
		return
	}

	b.record(burstEvent{at: now, dir: filepath.Dir(path), name: filepath.Base(path)}, false)
}

// observeRename is called when a file inside the watched tree was renamed.
func (b *burstDetector) observeRename(oldPath, newPath string) {
	if !b.enabled() || b.skip(newPath) {
		return
	}

	suffix := renamedSuffix(oldPath, newPath)
	if suffix == "" {
		return
	}

	b.record(burstEvent{at: b.now(), dir: filepath.Dir(newPath), name: filepath.Base(newPath), key: suffix}, true)
}

func (b *burstDetector) skip(path string) bool {
	if b.excluded.Match(path) {
		return true
	}

	return b.extra != nil && b.extra().Match(path)
}

// takeSample rations content reads; the caller holds mu.
func (b *burstDetector) takeSample(now time.Time) bool {
	if sec := now.Unix(); sec != b.sampleSec {
		b.sampleSec, b.sampleCount = sec, 0
	}

	if b.sampleCount >= sampleBudget {
		return false
	}

	b.sampleCount++

	return true
}

// record adds one suspicious change and fires the alert when the pattern is complete.
func (b *burstDetector) record(ev burstEvent, rename bool) {
	b.mu.Lock()

	list := b.events
	if rename {
		list = b.renames[ev.key]

		if list == nil && len(b.renames) >= maxRenameKinds {
			b.dropStaleRenames(ev.at)

			if len(b.renames) >= maxRenameKinds {
				b.mu.Unlock()
				return
			}
		}
	}

	list = append(pruneEvents(list, ev.at, b.window), ev)

	// Only the newest few multiples of the threshold matter, and the cap keeps
	// the check below cheap however many files change.
	if limit := 4 * b.threshold; len(list) > limit {
		list = list[len(list)-limit:]
	}

	if rename {
		b.renames[ev.key] = list
	} else {
		b.events = list
	}

	if len(list) < b.threshold || ev.at.Sub(b.lastAlert) < alertCooldown && !b.lastAlert.IsZero() {
		b.mu.Unlock()
		return
	}

	alert, ok := b.evaluate(list)
	if !ok || b.packageManagerActive(ev.at) {
		b.mu.Unlock()
		return
	}

	b.lastAlert = ev.at

	if rename {
		delete(b.renames, ev.key)
		alert.Kind = "rename"
	} else {
		b.events = nil
		alert.Kind = "content"
	}

	b.mu.Unlock()

	b.alert(alert)
}

// dropStaleRenames forgets rename lists that have gone quiet.
func (b *burstDetector) dropStaleRenames(now time.Time) {
	for key, list := range b.renames {
		if len(list) == 0 || now.Sub(list[len(list)-1].at) > b.window {
			delete(b.renames, key)
		}
	}
}

func pruneEvents(events []burstEvent, now time.Time, window time.Duration) []burstEvent {
	i := 0
	for i < len(events) && now.Sub(events[i].at) > window {
		i++
	}

	return events[i:]
}

// evaluate checks the count and spread of events, and builds the alert.
func (b *burstDetector) evaluate(events []burstEvent) (BurstAlert, bool) {
	if len(events) < b.threshold {
		return BurstAlert{}, false
	}

	dirs := map[string]struct{}{}
	for _, e := range events {
		dirs[e.dir] = struct{}{}
	}

	if len(dirs) < b.minDirs {
		return BurstAlert{}, false
	}

	a := BurstAlert{Count: len(events), Dirs: len(dirs)}

	list := make([]string, 0, len(dirs))
	for d := range dirs {
		list = append(list, d)
	}

	a.Root = commonParent(list)

	for _, e := range events {
		if len(a.Samples) < maxSamples {
			a.Samples = append(a.Samples, e.name)
		}
	}

	return a, true
}

// packageManagerActive reports whether a package manager works now or did in
// the last pkgGrace; the caller holds mu.
func (b *burstDetector) packageManagerActive(now time.Time) bool {
	if now.Sub(b.lastPkgChk) >= 5*time.Second {
		b.lastPkgChk = now

		if b.pkgBusy() {
			b.lastPkg = now
		}
	}

	return !b.lastPkg.IsZero() && now.Sub(b.lastPkg) < pkgGrace
}

// commonParent returns the deepest directory containing all of dirs.
func commonParent(dirs []string) string {
	if len(dirs) == 0 {
		return ""
	}

	parts := strings.Split(dirs[0], string(filepath.Separator))

	for _, d := range dirs[1:] {
		other := strings.Split(d, string(filepath.Separator))

		n := 0
		for n < len(parts) && n < len(other) && parts[n] == other[n] {
			n++
		}

		parts = parts[:n]
	}

	root := strings.Join(parts, string(filepath.Separator))
	if root == "" {
		return string(filepath.Separator)
	}

	return root
}

// renamedSuffix returns what a rename changed about the name when it looks like
// a document being marked: "<name>.docx" to "<name>.docx.locked" gives ".locked",
// and "<name>.docx" to "<name>.locked" gives ".locked" too.
func renamedSuffix(oldPath, newPath string) string {
	oldBase, newBase := filepath.Base(oldPath), filepath.Base(newPath)

	if _, doc := documentTypes[strings.ToLower(filepath.Ext(oldBase))]; !doc {
		return ""
	}

	if rest, ok := strings.CutPrefix(newBase, oldBase); ok && rest != "" {
		return strings.ToLower(rest)
	}

	stem := strings.TrimSuffix(oldBase, filepath.Ext(oldBase))
	if rest, ok := strings.CutPrefix(newBase, stem); ok && rest != "" && rest != filepath.Ext(oldBase) {
		if _, stillDoc := documentTypes[strings.ToLower(rest)]; !stillDoc {
			return strings.ToLower(rest)
		}
	}

	return ""
}

// documentType describes how to tell that a file still fits its extension.
type documentType struct {
	magics  [][]byte // any of these at offset 0
	ftyp    bool     // MP4/MOV family: "ftyp" etc at offset 4
	textual bool     // no magic: check for high entropy instead
}

var (
	magicZip      = [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06")}
	magicOLE      = [][]byte{{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}}
	documentTypes = map[string]documentType{
		".jpg": {magics: [][]byte{{0xff, 0xd8, 0xff}}}, ".jpeg": {magics: [][]byte{{0xff, 0xd8, 0xff}}},
		".png": {magics: [][]byte{{0x89, 'P', 'N', 'G'}}}, ".gif": {magics: [][]byte{[]byte("GIF8")}},
		".bmp": {magics: [][]byte{[]byte("BM")}}, ".pdf": {magics: [][]byte{[]byte("%PDF")}},
		".docx": {magics: magicZip}, ".xlsx": {magics: magicZip}, ".pptx": {magics: magicZip},
		".odt": {magics: magicZip}, ".ods": {magics: magicZip}, ".odp": {magics: magicZip},
		".zip": {magics: magicZip}, ".epub": {magics: magicZip},
		".doc": {magics: magicOLE}, ".xls": {magics: magicOLE}, ".ppt": {magics: magicOLE},
		".7z": {magics: [][]byte{{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}}}, ".rar": {magics: [][]byte{[]byte("Rar!")}},
		".gz": {magics: [][]byte{{0x1f, 0x8b}}}, ".bz2": {magics: [][]byte{[]byte("BZh")}},
		".mp4": {ftyp: true}, ".mov": {ftyp: true}, ".m4a": {ftyp: true},
		".mp3":    {magics: [][]byte{[]byte("ID3"), {0xff, 0xfb}, {0xff, 0xf3}, {0xff, 0xf2}}},
		".sqlite": {magics: [][]byte{[]byte("SQLite format 3\x00")}},
		".txt":    {textual: true}, ".csv": {textual: true}, ".sql": {textual: true}, ".md": {textual: true},
		".json": {textual: true}, ".xml": {textual: true}, ".html": {textual: true}, ".rtf": {magics: [][]byte{[]byte("{\\rtf")}},
	}
)

// suspicious reports whether head can no longer be what path's extension says.
func suspicious(path string, head []byte) bool {
	dt, ok := documentTypes[strings.ToLower(filepath.Ext(path))]
	if !ok || len(head) == 0 {
		return false
	}

	switch {
	case dt.textual:
		return len(head) >= 512 && entropy(head) > entropyLimit

	case dt.ftyp:
		return len(head) < 8 || !slices.Contains([]string{"ftyp", "moov", "mdat", "wide", "free", "skip"}, string(head[4:8]))

	default:
		for _, m := range dt.magics {
			if bytes.HasPrefix(head, m) {
				return false
			}
		}

		return true
	}
}

// entropy returns the Shannon entropy of b in bits per byte.
func entropy(b []byte) float64 {
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}

	var h float64

	n := float64(len(b))

	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}

	return h
}

func logAlert(a BurstAlert) {
	log.Info("Many documents changed in an unusual way",
		"kind", a.Kind, "files", a.Count, "folders", a.Dirs, "under", a.Root, "examples", strings.Join(a.Samples, ", "))
}
