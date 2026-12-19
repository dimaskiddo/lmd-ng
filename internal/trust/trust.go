// Package trust recognises files that a system package installed unchanged.
// Pattern signatures flag stock system files now and then; a file whose hash
// still equals the package manager's record is what the distribution shipped,
// so such a hit is not worth reporting.
package trust

import (
	"bufio"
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

// snapshot is one immutable reading of the package databases.
type snapshot struct {
	files map[string][16]byte
	stamp time.Time
}

// Index maps installed file paths to the MD5 their package recorded. It is
// built on first use, because most scans never need it, and rebuilt in the
// background of readers: scans keep using the previous snapshot meanwhile.
type Index struct {
	dpkgInfo, dpkgStatus, pacmanLocal string

	cur     atomic.Pointer[snapshot]
	checked atomic.Int64 // unix nano of the last change check
	build   sync.Mutex   // one builder at a time
}

// New indexes the package databases of the running system. On systems without
// dpkg or pacman it knows no files and trusts nothing.
func New() *Index {
	if runtime.GOOS != "linux" {
		return &Index{}
	}

	return NewWithRoots("/var/lib/dpkg/info", "/var/lib/dpkg/status", "/var/lib/pacman/local")
}

// NewWithRoots indexes the given package database locations.
func NewWithRoots(dpkgInfo, dpkgStatus, pacmanLocal string) *Index {
	return &Index{dpkgInfo: dpkgInfo, dpkgStatus: dpkgStatus, pacmanLocal: pacmanLocal}
}

// Verified reports whether path is a package-installed file whose content
// still matches the package record. md5Of computes the file's MD5 (hex); it is
// only called when the path is known, so unknown files cost nothing.
func (x *Index) Verified(path string, md5Of func() (string, error)) bool {
	if x == nil {
		return false
	}

	want, ok := x.lookup(path)
	if !ok {
		return false
	}

	got, err := md5Of()
	if err != nil {
		return false
	}

	raw, err := hex.DecodeString(got)

	return err == nil && len(raw) == 16 && [16]byte(raw) == want
}

func (x *Index) lookup(path string) ([16]byte, bool) {
	snap := x.current()

	for _, c := range candidates(path) {
		if sum, ok := snap.files[c]; ok {
			return sum, true
		}
	}

	return [16]byte{}, false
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

	stamp := newest(x.dpkgStatus, x.pacmanLocal)
	if cur != nil && stamp.Equal(cur.stamp) {
		return cur
	}

	files := make(map[string][16]byte)
	x.readDpkg(files)
	x.readPacman(files)

	snap := &snapshot{files: files, stamp: stamp}
	x.cur.Store(snap)

	log.Debug("Package file index built", "files", len(files))

	return snap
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

// readDpkg reads <dpkgInfo>/*.md5sums: lines of "<md5>  <path without leading />".
func (x *Index) readDpkg(files map[string][16]byte) {
	if x.dpkgInfo == "" {
		return
	}

	lists, err := filepath.Glob(filepath.Join(x.dpkgInfo, "*.md5sums"))
	if err != nil {
		log.Debug("Cannot list dpkg package files", "dir", x.dpkgInfo, "error", err)
		return
	}

	for _, list := range lists {
		f, err := os.Open(list)
		if err != nil {
			log.Debug("Skipping an unreadable dpkg package list", "file", list, "error", err)
			continue
		}

		err = scanLines(f, func(line string) {
			sum, path, ok := strings.Cut(line, " ")
			if !ok {
				return
			}

			if raw, err := hex.DecodeString(sum); err == nil && len(raw) == 16 {
				files["/"+strings.TrimLeft(path, " ")] = [16]byte(raw)
			}
		})
		if err != nil {
			log.Debug("A dpkg package list was only partly read", "file", list, "error", err)
		}

		f.Close()
	}
}

// readPacman reads <pacmanLocal>/*/mtree, a gzip file of mtree lines such as
// "./usr/bin/ls time=... md5digest=<hex> ...".
func (x *Index) readPacman(files map[string][16]byte) {
	if x.pacmanLocal == "" {
		return
	}

	trees, err := filepath.Glob(filepath.Join(x.pacmanLocal, "*", "mtree"))
	if err != nil {
		log.Debug("Cannot list pacman package files", "dir", x.pacmanLocal, "error", err)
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
					if raw, err := hex.DecodeString(sum); err == nil && len(raw) == 16 {
						files[unescapeMtree(fields[0][1:])] = [16]byte(raw)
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
