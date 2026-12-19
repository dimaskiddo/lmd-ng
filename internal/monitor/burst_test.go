package monitor

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

type fakeFS struct {
	mu    sync.Mutex
	files map[string][]byte
	reads int
}

func (f *fakeFS) read(path string) ([]byte, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reads++

	data := f.files[path]
	if len(data) > sampleBytes {
		data = data[:sampleBytes]
	}

	return data, int64(len(f.files[path])), nil
}

type burstRig struct {
	d      *burstDetector
	fs     *fakeFS
	clock  time.Time
	alerts []BurstAlert
	busy   bool
}

func newRig(t *testing.T, exclude ...string) *burstRig {
	t.Helper()

	r := &burstRig{fs: &fakeFS{files: map[string][]byte{}}, clock: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}

	r.d = newBurstDetector(config.BurstConfig{Mode: "notify", Threshold: 50, Window: "60s", MinDirs: 5, ExcludePaths: exclude},
		func(a BurstAlert) { r.alerts = append(r.alerts, a) })
	r.d.now = func() time.Time { return r.clock }
	r.d.read = r.fs.read
	r.d.pkgBusy = func() bool { return r.busy }

	return r
}

// advance moves the clock; observations in one second stay inside the sample budget.
func (r *burstRig) advance(d time.Duration) { r.clock = r.clock.Add(d) }

var (
	jpegHead = append([]byte{0xff, 0xd8, 0xff, 0xe0}, make([]byte, 600)...)
	pdfHead  = append([]byte("%PDF-1.7\n"), make([]byte, 600)...)
	docxHead = append([]byte("PK\x03\x04"), make([]byte, 600)...)
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(1)).Read(b)

	return b
}

// observeAll rewrites n files spread over dirs; content returns the new bytes for a name.
func (r *burstRig) observeAll(root string, n, dirs int, name func(i int) string, content func(i int) []byte) {
	for i := 0; i < n; i++ {
		p := filepath.Join(root, fmt.Sprintf("dir%d", i%dirs), name(i))
		r.fs.files[p] = content(i)
		r.d.observe(p)

		if i%sampleBudget == sampleBudget-1 {
			r.advance(time.Second) // the sample budget is per second
		}
	}
}

func TestEncryptorOverwritingDocumentsAcrossFoldersAlertsOnce(t *testing.T) {
	r := newRig(t)
	exts := []string{"a.jpg", "b.pdf", "c.docx", "d.txt"}

	r.observeAll("/home/u/Documents", 60, 6, func(i int) string { return fmt.Sprintf("f%d-%s", i, exts[i%4]) },
		func(int) []byte { return randomBytes(2048) })

	if len(r.alerts) != 1 {
		t.Fatalf("%d alerts, want exactly 1", len(r.alerts))
	}

	a := r.alerts[0]
	if a.Kind != "content" || a.Count < 50 || a.Dirs < 5 || !strings.HasPrefix(a.Root, "/home/u/Documents") || len(a.Samples) == 0 {
		t.Errorf("alert = %+v", a)
	}

	// Still encrypting: the cooldown keeps it to one alert.
	r.advance(5 * time.Minute)
	r.observeAll("/home/u/Documents", 60, 6, func(i int) string { return fmt.Sprintf("g%d.jpg", i) }, func(int) []byte { return randomBytes(2048) })

	if len(r.alerts) != 1 {
		t.Errorf("%d alerts during the cooldown, want 1", len(r.alerts))
	}

	r.advance(2 * time.Hour)
	r.observeAll("/home/u/Documents", 60, 6, func(i int) string { return fmt.Sprintf("h%d.jpg", i) }, func(int) []byte { return randomBytes(2048) })

	if len(r.alerts) != 2 {
		t.Errorf("%d alerts after the cooldown, want 2", len(r.alerts))
	}
}

func TestOrdinaryActivityNeverAlerts(t *testing.T) {
	jpg := func(int) []byte { return jpegHead }

	for name, run := range map[string]func(r *burstRig){
		"photo editor re-saves keep valid content": func(r *burstRig) {
			r.observeAll("/home/u/Pictures", 300, 8, func(i int) string { return fmt.Sprintf("p%d.jpg", i) }, jpg)
		},
		"backup restore writes valid documents": func(r *burstRig) {
			r.observeAll("/home/u/Documents", 300, 8, func(i int) string {
				return []string{"a.pdf", "b.docx"}[i%2]
			}, func(i int) []byte { return [][]byte{pdfHead, docxHead}[i%2] })
		},
		"editing plain text keeps low entropy": func(r *burstRig) {
			r.observeAll("/home/u/notes", 300, 8, func(i int) string { return fmt.Sprintf("n%d.txt", i) },
				func(int) []byte { return []byte(strings.Repeat("just some ordinary notes\n", 100)) })
		},
		"compressed data in files with no document extension": func(r *burstRig) {
			r.observeAll("/home/u/data", 300, 8, func(i int) string { return fmt.Sprintf("blob%d.bin", i) }, func(int) []byte { return randomBytes(2048) })
		},
		"empty files are not documents destroyed": func(r *burstRig) {
			r.observeAll("/home/u/tmp", 300, 8, func(i int) string { return fmt.Sprintf("e%d.jpg", i) }, func(int) []byte { return nil })
		},
	} {
		r := newRig(t)
		run(r)

		if len(r.alerts) != 0 {
			t.Errorf("%s: %d alerts, want none", name, len(r.alerts))
		}
	}
}

func TestBulkCreationOfNewFilesIsNotARewrite(t *testing.T) {
	r := newRig(t)

	for i := 0; i < 200; i++ {
		p := filepath.Join("/srv/uploads", fmt.Sprintf("d%d", i%8), fmt.Sprintf("up%d.jpg", i))
		r.fs.files[p] = randomBytes(2048) // even content that looks encrypted
		r.d.noteCreated(p)
		r.d.observe(p)

		if i%sampleBudget == 0 {
			r.advance(time.Second)
		}
	}

	if len(r.alerts) != 0 {
		t.Errorf("a file host receiving uploads raised %d alerts", len(r.alerts))
	}
}

func TestExcludedPlacesAndPackageManagersStaySilent(t *testing.T) {
	enc := func(int) []byte { return randomBytes(2048) }

	t.Run("excluded folders", func(t *testing.T) {
		r := newRig(t, "/usr/**", "/home/*/.local/share/Steam/**")
		r.observeAll("/usr/share/doc", 200, 8, func(i int) string { return fmt.Sprintf("x%d.txt", i) }, enc)
		r.observeAll("/home/u/.local/share/Steam/steamapps/common", 200, 8, func(i int) string { return fmt.Sprintf("a%d.png", i) }, enc)

		if len(r.alerts) != 0 {
			t.Errorf("%d alerts from excluded folders", len(r.alerts))
		}
	})

	t.Run("while a package manager works, and for a while after", func(t *testing.T) {
		r := newRig(t)
		r.busy = true

		r.observeAll("/home/u/Documents", 120, 8, func(i int) string { return fmt.Sprintf("a%d.jpg", i) }, enc)

		if len(r.alerts) != 0 {
			t.Fatalf("%d alerts during an upgrade", len(r.alerts))
		}

		r.busy = false
		r.advance(2 * time.Minute)
		r.observeAll("/home/u/Documents", 120, 8, func(i int) string { return fmt.Sprintf("b%d.jpg", i) }, enc)

		if len(r.alerts) != 0 {
			t.Errorf("%d alerts inside the grace period after an upgrade", len(r.alerts))
		}

		r.advance(15 * time.Minute)
		r.observeAll("/home/u/Documents", 120, 8, func(i int) string { return fmt.Sprintf("c%d.jpg", i) }, enc)

		if len(r.alerts) != 1 {
			t.Errorf("%d alerts after the grace period, want 1", len(r.alerts))
		}
	})

	t.Run("folders the user excluded", func(t *testing.T) {
		r := newRig(t)
		r.d.extra = func() *util.PathMatcher { m, _ := util.NewPathMatcher([]string{"/srv/backups/**"}); return m }

		r.observeAll("/srv/backups", 200, 8, func(i int) string { return fmt.Sprintf("a%d.jpg", i) }, enc)

		if len(r.alerts) != 0 {
			t.Errorf("%d alerts from a user-excluded folder", len(r.alerts))
		}
	})
}

func TestFewFoldersIsNotEnough(t *testing.T) {
	r := newRig(t)
	r.observeAll("/home/u/one", 200, 2, func(i int) string { return fmt.Sprintf("a%d.jpg", i) }, func(int) []byte { return randomBytes(2048) })

	if len(r.alerts) != 0 {
		t.Errorf("%d alerts for changes in only 2 folders", len(r.alerts))
	}
}

func TestChangesSpreadOverTimeDoNotAdd(t *testing.T) {
	r := newRig(t)

	for i := 0; i < 200; i++ {
		p := filepath.Join("/home/u", fmt.Sprintf("d%d", i%8), fmt.Sprintf("a%d.jpg", i))
		r.fs.files[p] = randomBytes(2048)
		r.d.observe(p)
		r.advance(10 * time.Second) // 6 per minute: well under the threshold
	}

	if len(r.alerts) != 0 {
		t.Errorf("%d alerts for a slow trickle", len(r.alerts))
	}
}

func TestRenameToOneNewEndingAlerts(t *testing.T) {
	r := newRig(t)

	for i := 0; i < 60; i++ {
		old := filepath.Join("/home/u", fmt.Sprintf("d%d", i%6), fmt.Sprintf("report%d.docx", i))
		r.d.observeRename(old, old+".locked")
	}

	if len(r.alerts) != 1 || r.alerts[0].Kind != "rename" {
		t.Fatalf("alerts = %+v", r.alerts)
	}

	r2 := newRig(t)

	for i := 0; i < 200; i++ { // ordinary renames: different endings, or not documents
		old := filepath.Join("/home/u", fmt.Sprintf("d%d", i%6), fmt.Sprintf("f%d.docx", i))
		r2.d.observeRename(old, fmt.Sprintf("%s.v%d", old, i))
		r2.d.observeRename(filepath.Join("/home/u/x", fmt.Sprintf("f%d.o", i)), filepath.Join("/home/u/x", fmt.Sprintf("f%d.o.bak", i)))
	}

	if len(r2.alerts) != 0 {
		t.Errorf("%d alerts for unrelated renames", len(r2.alerts))
	}
}

func TestContentSamplingIsRateLimited(t *testing.T) {
	r := newRig(t)

	for i := 0; i < 5000; i++ {
		p := fmt.Sprintf("/home/u/d%d/f%d.jpg", i%8, i)
		r.fs.files[p] = jpegHead
		r.d.observe(p) // all in the same second
	}

	if r.fs.reads > sampleBudget {
		t.Errorf("%d files were opened in one second, the budget is %d", r.fs.reads, sampleBudget)
	}
}

func TestOffModeDoesNothing(t *testing.T) {
	r := newRig(t)
	r.d.mode = "off"

	r.observeAll("/home/u", 200, 8, func(i int) string { return fmt.Sprintf("a%d.jpg", i) }, func(int) []byte { return randomBytes(2048) })

	if len(r.alerts) != 0 || r.fs.reads != 0 {
		t.Errorf("mode off still looked at files: %d alerts, %d reads", len(r.alerts), r.fs.reads)
	}
}

func TestSuspiciousAndHelpers(t *testing.T) {
	cases := []struct {
		path string
		head []byte
		want bool
	}{
		{"a.jpg", jpegHead, false}, {"a.jpg", randomBytes(900), true}, {"a.JPG", randomBytes(900), true},
		{"a.pdf", pdfHead, false}, {"a.docx", docxHead, false}, {"a.docx", pdfHead, true},
		{"a.mp4", append([]byte{0, 0, 0, 0x20}, []byte("ftypisom")...), false}, {"a.mp4", randomBytes(900), true},
		{"a.txt", []byte(strings.Repeat("plain text ", 100)), false}, {"a.txt", randomBytes(2048), true},
		{"a.txt", randomBytes(100), false}, // too short to judge
		{"a.unknown", randomBytes(900), false}, {"a.jpg", nil, false},
	}

	for _, c := range cases {
		if got := suspicious(c.path, c.head); got != c.want {
			t.Errorf("suspicious(%s, %d bytes) = %v, want %v", c.path, len(c.head), got, c.want)
		}
	}

	if got := commonParent([]string{"/home/u/a", "/home/u/b/c", "/home/u/a/d"}); got != "/home/u" {
		t.Errorf("commonParent = %q", got)
	}

	for old, tc := range map[string][2]string{
		"keep":    {"/x/a.docx", "/x/a.docx.locked"},
		"swap":    {"/x/a.docx", "/x/a.locked"},
		"plain":   {"/x/a.o", "/x/a.o.bak"},
		"samedoc": {"/x/a.docx", "/x/a.pdf"},
	} {
		got := renamedSuffix(tc[0], tc[1])
		wantEmpty := old == "plain" || old == "samedoc"

		if (got == "") != wantEmpty {
			t.Errorf("%s: renamedSuffix = %q", old, got)
		}
	}
}

func TestMassCreationDoesNotStallOnAFullMap(t *testing.T) {
	r := newRig(t)

	for i := 0; i < maxCreated; i++ {
		r.d.created[fmt.Sprintf("/data/f%d", i)] = r.clock
	}

	start := time.Now()

	for i := 0; i < 200000; i++ {
		r.d.noteCreated(fmt.Sprintf("/data/new%d", i))
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("200k creates on a full map took %v: the map is pruned on every call", took)
	}

	if len(r.d.created) > maxCreated {
		t.Errorf("created map grew to %d", len(r.d.created))
	}
}

func TestExcludedPathsAreNotRememberedAsCreated(t *testing.T) {
	r := newRig(t, "**/node_modules/**")
	r.d.noteCreated("/srv/app/node_modules/x/index.js")

	if len(r.d.created) != 0 {
		t.Errorf("excluded path was stored: %v", r.d.created)
	}
}

func TestRenameStormStaysBounded(t *testing.T) {
	r := newRig(t)

	start := time.Now()

	for i := 0; i < 50000; i++ {
		r.d.observeRename("/data/a/report.jpg", "/data/a/report.jpg.bak")
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("50k renames in one folder took %v", took)
	}

	if got := len(r.d.renames[".bak"]); got > 4*r.d.threshold {
		t.Errorf("rename list holds %d events, want at most %d", got, 4*r.d.threshold)
	}

	if len(r.alerts) != 0 {
		t.Errorf("one folder must not alert: %v", r.alerts)
	}
}

func TestManyDifferentEndingsDoNotGrowWithoutBound(t *testing.T) {
	r := newRig(t)

	for i := 0; i < 1000; i++ {
		r.d.observeRename("/data/a/report.docx", fmt.Sprintf("/data/a/report.docx.ext%d", i))
	}

	if got := len(r.d.renames); got > maxRenameKinds {
		t.Errorf("%d different endings tracked, want at most %d", got, maxRenameKinds)
	}
}
