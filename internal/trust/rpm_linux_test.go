package trust

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

func TestRPMPackageFilesAreRecordedWithTheirDigestAlgorithm(t *testing.T) {
	pkg := &rpmdb.PackageInfo{
		Name:            "tools",
		DigestAlgorithm: rpmdb.PGPHASHALGO_SHA256,
		DirNames:        []string{"/usr/bin/", "/etc/tools/", "/var/lib/tools/"},
		BaseNames:       []string{"tool", "tool.conf", "ghost", "dir", "link", "notrailing"},
		DirIndexes:      []int32{0, 1, 2, 0, 0, 1},
		FileDigests:     []string{sum256("tool"), sum256("conf"), sum256("ghost"), "", "", "not hex"},
		FileFlags:       []int32{0, rpmdb.RPMFILE_CONFIG, rpmdb.RPMFILE_GHOST, 0, 0, 0},
	}

	files := map[string]record{}
	addRPMPackage(files, pkg)

	x := &Index{}
	x.cur.Store(&snapshot{files: files})
	x.checked.Store(1 << 62)

	for path, want := range map[string]bool{
		"/usr/bin/tool":         true,
		"/etc/tools/tool.conf":  true,
		"/var/lib/tools/ghost":  false,
		"/usr/bin/dir":          false,
		"/usr/bin/link":         false,
		"/etc/tools/notrailing": false,
	} {
		if _, ok := files[path]; ok != want {
			t.Errorf("%s recorded = %v, want %v", path, ok, want)
		}
	}

	if !x.Verified("/usr/bin/tool", md5Of("tool")) || x.Verified("/usr/bin/tool", md5Of("tool patched")) {
		t.Error("a SHA-256 record must verify the right content only")
	}
}

func TestRPMWithoutADigestAlgorithmMeansMD5(t *testing.T) {
	files := map[string]record{}
	addRPMPackage(files, &rpmdb.PackageInfo{
		DirNames: []string{"/usr/bin/"}, BaseNames: []string{"old"}, DirIndexes: []int32{0},
		FileDigests: []string{sum("old")},
	})

	if rec, ok := files["/usr/bin/old"]; !ok || rec.alg != MD5 {
		t.Fatalf("record = %+v, %v; want MD5", rec, ok)
	}
}

func TestRPMPackagesWithOtherDigestsOrDamagedListsAreSkipped(t *testing.T) {
	files := map[string]record{}

	addRPMPackage(files, &rpmdb.PackageInfo{
		DigestAlgorithm: rpmdb.PGPHASHALGO_SHA512,
		DirNames:        []string{"/a/"}, BaseNames: []string{"f"}, DirIndexes: []int32{0},
		FileDigests: []string{sum256("f") + sum256("f")},
	})
	addRPMPackage(files, &rpmdb.PackageInfo{
		DigestAlgorithm: rpmdb.PGPHASHALGO_SHA256,
		DirNames:        []string{"/a/"}, BaseNames: []string{"g", "h"}, DirIndexes: []int32{7, 0},
		FileDigests: []string{sum256("g"), sum256("h")},
	})

	if len(files) != 0 {
		t.Errorf("recorded %v, want nothing", files)
	}
}

func TestAnUnreadableRPMDatabaseTrustsNothingAndDoesNotFail(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "Packages")

	if err := os.WriteFile(broken, []byte("this is not a database at all"), 0o644); err != nil {
		t.Fatal(err)
	}

	x := NewWithRoots(Roots{RPM: []string{filepath.Join(dir, "missing.sqlite"), broken}})

	if x.Verified("/usr/bin/ls", md5Of("ls")) {
		t.Error("nothing can be trusted from an unreadable database")
	}
}

func TestAnRPMSQLiteDatabaseOpensReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("the sqlite driver is not registered: %v", err)
	}

	if _, err := db.Exec("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}

	db.Close()

	before, _ := os.ReadDir(filepath.Dir(path))

	opened, err := rpmdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	pkgs, err := opened.ListPackages()
	if err != nil || len(pkgs) != 0 {
		t.Fatalf("ListPackages = %v, %v; want an empty list", pkgs, err)
	}

	if after, _ := os.ReadDir(filepath.Dir(path)); len(after) != len(before) {
		t.Errorf("reading the database left files beside it: %v", after)
	}
}
