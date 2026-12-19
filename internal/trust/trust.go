// Package trust recognises files that a system package installed unchanged.
// Pattern signatures flag stock system files now and then; a file whose hash
// still equals the package manager's record (dpkg, rpm or pacman) is what the
// distribution shipped, so such a hit is not worth reporting.
package trust

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// recheckEvery limits how often the package databases are checked for changes.
const recheckEvery = time.Minute

// Alg is the hash a package manager recorded for a file.
type Alg uint8

const (
	MD5 Alg = iota + 1
	SHA256
)

func (a Alg) size() int {
	if a == SHA256 {
		return 32
	}

	return 16
}

// record is the digest a package recorded for one file.
type record struct {
	sum [32]byte
	alg Alg
}

func newRecord(alg Alg, hexSum string) (record, bool) {
	raw, err := hex.DecodeString(hexSum)
	if err != nil || len(raw) != alg.size() {
		return record{}, false
	}

	r := record{alg: alg}
	copy(r.sum[:], raw)

	return r, true
}

func (r record) matches(hexSum string) bool {
	raw, err := hex.DecodeString(hexSum)

	return err == nil && bytes.Equal(raw, r.sum[:r.alg.size()])
}

// snapshot is one immutable reading of the package databases.
type snapshot struct {
	files map[string]record
	stamp time.Time
}

// Roots are the package database locations to index; an empty one is skipped.
type Roots struct {
	DpkgStatus    string   // status file
	DpkgStatusDir string   // status.d, used by distroless images
	DpkgInfo      string   // *.md5sums lists
	PacmanLocal   string   // one directory per package, each with an mtree
	RPM           []string // candidate rpm databases; the first that exists is read
}

// Index maps installed file paths to the digest their package recorded. It is
// built on first use, because most scans never need it, and rebuilt in the
// background of readers: scans keep using the previous snapshot meanwhile.
type Index struct {
	roots Roots

	cur     atomic.Pointer[snapshot]
	checked atomic.Int64 // unix nano of the last change check
	build   sync.Mutex   // one builder at a time
}

// New indexes the package databases of the running system. On systems with no
// supported package manager it knows no files and trusts nothing.
func New() *Index {
	if runtime.GOOS != "linux" {
		return &Index{}
	}

	var rpm []string

	// Newer systems keep the database under /usr/lib/sysimage and link /var/lib/rpm to it.
	for _, dir := range []string{"/usr/lib/sysimage/rpm", "/var/lib/rpm"} {
		for _, name := range []string{"rpmdb.sqlite", "Packages.db", "Packages"} {
			rpm = append(rpm, filepath.Join(dir, name))
		}
	}

	return NewWithRoots(Roots{
		DpkgStatus:    "/var/lib/dpkg/status",
		DpkgStatusDir: "/var/lib/dpkg/status.d",
		DpkgInfo:      "/var/lib/dpkg/info",
		PacmanLocal:   "/var/lib/pacman/local",
		RPM:           rpm,
	})
}

// NewWithRoots indexes the given package database locations.
func NewWithRoots(r Roots) *Index {
	return &Index{roots: r}
}

// Verified reports whether path is a package-installed file whose content
// still matches the package record. digest computes the file's hash (hex) in
// the algorithm the package used; it is only called when the path is known,
// so unknown files cost nothing.
func (x *Index) Verified(path string, digest func(Alg) (string, error)) bool {
	if x == nil {
		return false
	}

	want, ok := x.lookup(path)
	if !ok {
		return false
	}

	got, err := digest(want.alg)

	return err == nil && want.matches(got)
}

func (x *Index) lookup(path string) (record, bool) {
	snap := x.current()

	for _, c := range candidates(path) {
		if rec, ok := snap.files[c]; ok {
			return rec, true
		}
	}

	return record{}, false
}

// candidates lists the names a package may know path under: with merged /usr,
// /usr/bin/ls is recorded as /bin/ls by some packages.
func candidates(path string) []string {
	path = filepath.Clean(path)
	out := []string{path}

	for _, dir := range []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"} {
		if prefix := "/usr/" + dir + "/"; strings.HasPrefix(path, prefix) {
			out = append(out, "/"+path[len("/usr/"):])
		}
	}

	return out
}

// current returns the snapshot, building or refreshing it when due. Readers
// never wait for a refresh, only for the very first build.
func (x *Index) current() *snapshot {
	cur := x.cur.Load()
	if cur != nil && time.Since(time.Unix(0, x.checked.Load())) < recheckEvery {
		return cur
	}

	if cur != nil {
		if !x.build.TryLock() {
			return cur
		}
	} else {
		x.build.Lock()
	}
	defer x.build.Unlock()

	if latest := x.cur.Load(); latest != cur {
		return latest
	}

	x.checked.Store(time.Now().UnixNano())

	stamp := newest(x.roots.DpkgStatus, x.roots.DpkgStatusDir, x.roots.PacmanLocal, rpmDatabase(x.roots.RPM))
	if cur != nil && stamp.Equal(cur.stamp) {
		return cur
	}

	files := make(map[string]record)
	x.readDpkg(files)
	x.readPacman(files)
	x.readRPM(files)

	snap := &snapshot{files: files, stamp: stamp}
	x.cur.Store(snap)

	log.Debug("Package file index built", "files", len(files))

	return snap
}

// rpmDatabase returns the first of the candidate rpm databases that exists.
func rpmDatabase(candidates []string) string {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}

	return ""
}

func newest(paths ...string) time.Time {
	var t time.Time

	for _, p := range paths {
		if p == "" {
			continue
		}

		if info, err := os.Stat(p); err == nil && info.ModTime().After(t) {
			t = info.ModTime()
		}
	}

	return t
}

// readPacman reads <pacmanLocal>/*/mtree, a gzip file of mtree lines such as
// "./usr/bin/ls time=... md5digest=<hex> ...".
func (x *Index) readPacman(files map[string]record) {
	if x.roots.PacmanLocal == "" {
		return
	}

	trees, err := filepath.Glob(filepath.Join(x.roots.PacmanLocal, "*", "mtree"))
	if err != nil {
		log.Debug("Cannot list pacman package files", "dir", x.roots.PacmanLocal, "error", err)
		return
	}

	for _, tree := range trees {
		f, err := os.Open(tree)
		if err != nil {
			log.Debug("Skipping an unreadable pacman package list", "file", tree, "error", err)
			continue
		}

		gz, err := gzip.NewReader(f)
		if err != nil {
			log.Debug("Skipping a damaged pacman package list", "file", tree, "error", err)
			f.Close()

			continue
		}

		if err := scanLines(gz, func(line string) {
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.HasPrefix(fields[0], "./") {
				return
			}

			for _, kv := range fields[1:] {
				if sum, ok := strings.CutPrefix(kv, "md5digest="); ok {
					if rec, ok := newRecord(MD5, sum); ok {
						files[unescapeMtree(fields[0][1:])] = rec
					}
				}
			}
		}); err != nil {
			log.Debug("A pacman package list was only partly read", "file", tree, "error", err)
		}

		f.Close()
	}
}

// scanLines calls fn for each line of r and returns what stopped the reading:
// a damaged stream or a line over 1 MiB.
func scanLines(r io.Reader, fn func(line string)) error {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for s.Scan() {
		fn(s.Text())
	}

	return s.Err()
}

// unescapeMtree decodes the \NNN octal escapes mtree uses for spaces and other
// special characters in file names.
func unescapeMtree(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}

	var b strings.Builder

	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3

				continue
			}
		}

		b.WriteByte(s[i])
	}

	return b.String()
}
