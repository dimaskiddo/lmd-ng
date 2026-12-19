package trust

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

const md5sumsSuffix = ".md5sums"

// readDpkg reads the *.md5sums lists of installed packages: lines of
// "<md5>  <path without leading />". A list a removed package left behind is
// not trusted, because nothing vouches for the files any more.
func (x *Index) readDpkg(files map[string]record) {
	names := make(map[string]struct{})

	if x.roots.DpkgStatus != "" {
		readStatusFile(x.roots.DpkgStatus, names)
	}

	if dir := x.roots.DpkgStatusDir; dir != "" {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if !e.IsDir() && !strings.HasSuffix(e.Name(), md5sumsSuffix) {
					readStatusFile(filepath.Join(dir, e.Name()), names)
				}
			}
		}
	}

	if len(names) == 0 {
		return
	}

	for _, dir := range []string{x.roots.DpkgInfo, x.roots.DpkgStatusDir} {
		readLists(dir, names, files)
	}
}

func readStatusFile(path string, names map[string]struct{}) {
	f, err := os.Open(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Debug("Cannot read the dpkg status", "file", path, "error", err)
		}

		return
	}
	defer f.Close()

	if err := parseStatus(f, names); err != nil {
		log.Debug("The dpkg status was only partly read", "file", path, "error", err)
	}
}

// parseStatus adds the list names ("name" and "name:arch") of the installed
// packages in a dpkg status file. A package counts as installed unless dpkg
// wants it removed or purged, or it lacks a name or version.
func parseStatus(r io.Reader, names map[string]struct{}) error {
	var pkg, version, arch, status string

	flush := func() {
		if pkg != "" && version != "" && !removed(status) {
			names[pkg] = struct{}{}

			if arch != "" {
				names[pkg+":"+arch] = struct{}{}
			}
		}

		pkg, version, arch, status = "", "", "", ""
	}

	err := scanLines(r, func(line string) {
		if line == "" {
			flush()
			return
		}

		if line[0] == ' ' || line[0] == '\t' {
			return
		}

		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return
		}

		value = strings.TrimSpace(value)

		switch strings.ToLower(key) {
		case "package":
			pkg = value
		case "version":
			version = value
		case "architecture":
			arch = value
		case "status":
			status = value
		}
	})

	flush()

	return err
}

// removed reports whether a Status value ("want flag state") says the package
// is to be removed.
func removed(status string) bool {
	for _, f := range strings.Fields(status) {
		if f == "deinstall" || f == "purge" {
			return true
		}
	}

	return false
}

// readLists reads the md5sums lists in dir that belong to an installed package.
func readLists(dir string, names map[string]struct{}, files map[string]record) {
	if dir == "" {
		return
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Debug("Cannot list dpkg package files", "dir", dir, "error", err)
		}

		return
	}

	for _, e := range entries {
		stem, ok := strings.CutSuffix(e.Name(), md5sumsSuffix)
		if _, installed := names[stem]; !ok || !installed || e.IsDir() {
			continue
		}

		list := filepath.Join(dir, e.Name())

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

			if rec, ok := newRecord(MD5, sum); ok {
				files["/"+strings.TrimLeft(path, " ")] = rec
			}
		})
		if err != nil {
			log.Debug("A dpkg package list was only partly read", "file", list, "error", err)
		}

		f.Close()
	}
}
