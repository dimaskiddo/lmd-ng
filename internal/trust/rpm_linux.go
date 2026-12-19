package trust

import (
	"path"

	// go-rpmdb opens SQLite databases by driver name but does not register the
	// driver, so a RHEL 9 or Fedora database would fail to open without it.
	_ "github.com/glebarez/go-sqlite"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// readRPM reads the file digests of every installed rpm package.
// ponytail: go-rpmdb's ListPackages leaves its reader goroutine blocked when a
// package fails to parse. That costs one goroutine, at most once per database change.
func (x *Index) readRPM(files map[string]record) {
	dbPath := rpmDatabase(x.roots.RPM)
	if dbPath == "" {
		return
	}

	db, err := rpmdb.Open(dbPath)
	if err != nil {
		log.Warn("Cannot open the rpm database, package files stay unverified", "path", dbPath, "error", err)
		return
	}
	defer db.Close()

	pkgs, err := db.ListPackages()
	if err != nil {
		log.Warn("Cannot read the rpm database, package files stay unverified", "path", dbPath, "error", err)
		return
	}

	for _, pkg := range pkgs {
		addRPMPackage(files, pkg)
	}
}

// addRPMPackage records the files of one package that carry a digest. Folders,
// links and ghost files have none, and digests other than MD5 and SHA-256 are skipped.
func addRPMPackage(files map[string]record, pkg *rpmdb.PackageInfo) {
	var alg Alg

	switch pkg.DigestAlgorithm {
	case 0, rpmdb.PGPHASHALGO_MD5: // rpm's default when the package names none
		alg = MD5
	case rpmdb.PGPHASHALGO_SHA256:
		alg = SHA256
	default:
		log.Debug("Skipping an rpm package with an unsupported file digest", "package", pkg.Name, "algorithm", pkg.DigestAlgorithm.String())
		return
	}

	names, err := pkg.InstalledFileNames()
	if err != nil {
		log.Debug("Skipping an rpm package with a damaged file list", "package", pkg.Name, "error", err)
		return
	}

	for i, name := range names {
		if i >= len(pkg.FileDigests) || pkg.FileDigests[i] == "" {
			continue
		}

		if i < len(pkg.FileFlags) && pkg.FileFlags[i]&rpmdb.RPMFILE_GHOST != 0 {
			continue
		}

		if rec, ok := newRecord(alg, pkg.FileDigests[i]); ok {
			files[path.Clean(name)] = rec
		}
	}
}
