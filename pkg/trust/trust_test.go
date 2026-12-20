package trust

import (
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func sum(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func sum256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func installed(name, arch string) string {
	return "Package: " + name + "\nVersion: 1.0\nArchitecture: " + arch + "\nStatus: install ok installed\nDescription: x\n more text\n\n"
}

func fixture(t *testing.T) *Index {
	t.Helper()

	root := t.TempDir()

	info := filepath.Join(root, "info")
	os.MkdirAll(info, 0o755)
	os.WriteFile(filepath.Join(info, "wine:amd64.md5sums"),
		[]byte(sum("kernel32 body")+"  usr/lib/x86_64-linux-gnu/wine/kernel32.dll\n"+sum("ls body")+"  bin/ls\n"), 0o644)
	os.WriteFile(filepath.Join(root, "status"), []byte(installed("wine", "amd64")), 0o644)

	pac := filepath.Join(root, "local", "wine-9-1")
	os.MkdirAll(pac, 0o755)
	f, _ := os.Create(filepath.Join(pac, "mtree"))
	gz := gzip.NewWriter(f)
	gz.Write([]byte("#mtree\n/set type=file uid=0\n./usr/share/my\\040dir/file.txt time=1.0 size=4 md5digest=" + sum("spaced") + " sha256digest=00\n./usr/bin time=1.0 type=dir\n"))
	gz.Close()
	f.Close()

	return NewWithRoots(Roots{DpkgInfo: info, DpkgStatus: filepath.Join(root, "status"), PacmanLocal: filepath.Join(root, "local")})
}

// md5Of answers with the digest of content in whichever algorithm the index asks for.
func md5Of(content string) func(Alg) (string, error) {
	return func(a Alg) (string, error) {
		if a == SHA256 {
			return sum256(content), nil
		}

		return sum(content), nil
	}
}

func TestVerifiedMatchesUnmodifiedPackageFilesOnly(t *testing.T) {
	x := fixture(t)

	if !x.Verified("/usr/lib/x86_64-linux-gnu/wine/kernel32.dll", md5Of("kernel32 body")) {
		t.Error("an unmodified dpkg file must be trusted")
	}
	if x.Verified("/usr/lib/x86_64-linux-gnu/wine/kernel32.dll", md5Of("kernel32 body PATCHED")) {
		t.Error("a modified file must not be trusted")
	}
	if x.Verified("/home/u/kernel32.dll", md5Of("kernel32 body")) {
		t.Error("the same content outside the package path must not be trusted")
	}
	if !x.Verified("/usr/share/my dir/file.txt", md5Of("spaced")) {
		t.Error("an unmodified pacman file (escaped space in mtree) must be trusted")
	}
}

func TestVerifiedHandlesMergedUsr(t *testing.T) {
	x := fixture(t)

	if !x.Verified("/usr/bin/ls", md5Of("ls body")) {
		t.Error("/usr/bin/ls is /bin/ls in the package record")
	}
}

func TestVerifiedHashesOnlyKnownPaths(t *testing.T) {
	x := fixture(t)

	called := false
	x.Verified("/var/www/upload.php", func(Alg) (string, error) { called = true; return "", nil })

	if called {
		t.Error("the file must not be hashed when no package owns the path")
	}
}

func TestIndexFollowsPackageDatabaseChanges(t *testing.T) {
	x := fixture(t)

	if x.Verified("/usr/bin/new-tool", md5Of("new")) {
		t.Fatal("unknown file trusted")
	}

	os.WriteFile(filepath.Join(x.roots.DpkgInfo, "newpkg.md5sums"), []byte(sum("new")+"  usr/bin/new-tool\n"), 0o644)
	os.WriteFile(x.roots.DpkgStatus, []byte(installed("wine", "amd64")+installed("newpkg", "all")), 0o644)
	future := x.cur.Load().stamp.Add(2 * recheckEvery)
	os.Chtimes(x.roots.DpkgStatus, future, future)
	x.checked.Add(-int64(2 * recheckEvery))

	if !x.Verified("/usr/bin/new-tool", md5Of("new")) {
		t.Error("a package installed after the index was built must be picked up")
	}
}

func TestNilAndEmptyIndexTrustNothing(t *testing.T) {
	var nilIndex *Index
	if nilIndex.Verified("/usr/bin/ls", md5Of("x")) || (&Index{}).Verified("/usr/bin/ls", md5Of("x")) {
		t.Error("an index without data must trust nothing")
	}
}

func TestUnescapeMtree(t *testing.T) {
	for in, want := range map[string]string{
		`/a/b`:           "/a/b",
		`/my\040dir/f`:   "/my dir/f",
		`/tab\011x`:      "/tab\tx",
		`/trailing\`:     `/trailing\`,
		`/bad\9zzescape`: `/bad\9zzescape`,
	} {
		if got := unescapeMtree(in); got != want {
			t.Errorf("unescapeMtree(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadersKeepUsingTheOldIndexWhileItIsRebuilt(t *testing.T) {
	x := fixture(t)
	x.Verified("/bin/ls", md5Of("ls body")) // first build

	x.checked.Add(-int64(2 * recheckEvery)) // a refresh is due
	x.build.Lock()                          // and someone else is doing it

	done := make(chan bool, 1)
	go func() { done <- x.Verified("/bin/ls", md5Of("ls body")) }()

	select {
	case ok := <-done:
		if !ok {
			t.Error("the previous snapshot must still answer")
		}

	case <-time.After(2 * time.Second):
		t.Fatal("a reader waited for a refresh")
	}

	x.build.Unlock()
}

func TestADamagedPacmanListIsSkippedNotFatal(t *testing.T) {
	x := fixture(t)

	bad := filepath.Join(filepath.Dir(x.roots.DpkgStatus), "local", "broken-1")
	os.MkdirAll(bad, 0o755)
	os.WriteFile(filepath.Join(bad, "mtree"), []byte("not gzip at all"), 0o644)

	if !x.Verified("/usr/lib/x86_64-linux-gnu/wine/kernel32.dll", md5Of("kernel32 body")) {
		t.Error("one damaged list must not hide the others")
	}
}

// dpkgIndex builds an index over a status file and the given md5sums lists.
func dpkgIndex(t *testing.T, status string, lists map[string]string) *Index {
	t.Helper()

	root := t.TempDir()
	info := filepath.Join(root, "info")

	if err := os.MkdirAll(info, 0o755); err != nil {
		t.Fatal(err)
	}

	for name, body := range lists {
		if err := os.WriteFile(filepath.Join(info, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(root, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}

	return NewWithRoots(Roots{DpkgInfo: info, DpkgStatus: filepath.Join(root, "status")})
}

func TestDpkgListsOfRemovedOrUnknownPackagesAreNotTrusted(t *testing.T) {
	status := installed("kept", "amd64") +
		"Package: removed\nVersion: 1\nStatus: deinstall ok config-files\n\n" +
		"Package: purged\nVersion: 1\nStatus: purge ok not-installed\n\n" +
		"Package: noversion\nStatus: install ok installed\n\n"

	lists := map[string]string{}
	for _, n := range []string{"kept", "removed", "purged", "noversion", "orphan"} {
		lists[n+".md5sums"] = sum(n) + "  usr/bin/" + n + "\n"
	}

	x := dpkgIndex(t, status, lists)

	for name, want := range map[string]bool{"kept": true, "removed": false, "purged": false, "noversion": false, "orphan": false} {
		if got := x.Verified("/usr/bin/"+name, md5Of(name)); got != want {
			t.Errorf("%s trusted = %v, want %v", name, got, want)
		}
	}
}

func TestDpkgListsAreFoundByNameOrNameAndArchitecture(t *testing.T) {
	status := installed("plain", "amd64") + installed("multi", "i386") + installed("other", "amd64")

	x := dpkgIndex(t, status, map[string]string{
		"plain.md5sums":       sum("plain") + "  usr/bin/plain\n",
		"multi:i386.md5sums":  sum("multi") + "  usr/bin/multi\n",
		"other:arm64.md5sums": sum("other") + "  usr/bin/other\n",
	})

	for name, want := range map[string]bool{"plain": true, "multi": true, "other": false} {
		if got := x.Verified("/usr/bin/"+name, md5Of(name)); got != want {
			t.Errorf("%s trusted = %v, want %v", name, got, want)
		}
	}
}

func TestDpkgStatusWithoutAStatusFieldCountsAsInstalled(t *testing.T) {
	x := dpkgIndex(t, "Package: bare\nVersion: 2\n", map[string]string{"bare.md5sums": sum("bare") + "  usr/bin/bare\n"})

	if !x.Verified("/usr/bin/bare", md5Of("bare")) {
		t.Error("a package paragraph with no Status line is taken as installed")
	}
}

func TestDpkgStatusDirHoldsPackagesAndTheirLists(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "status.d")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "base-files"), []byte(installed("base-files", "amd64")), 0o644)
	os.WriteFile(filepath.Join(dir, "base-files.md5sums"), []byte(sum("issue")+"  etc/issue\n"), 0o644)

	x := NewWithRoots(Roots{DpkgStatusDir: dir})

	if !x.Verified("/etc/issue", md5Of("issue")) {
		t.Error("distroless layout (status.d) must be read")
	}
}

func TestSHA256RecordsAreComparedWithSHA256(t *testing.T) {
	x := &Index{}
	x.cur.Store(&snapshot{files: map[string]record{}})

	rec, ok := newRecord(SHA256, sum256("body"))
	if !ok {
		t.Fatal("valid record refused")
	}

	x.cur.Load().files["/usr/bin/x"] = rec
	x.checked.Store(time.Now().UnixNano())

	var asked []Alg

	probe := func(content string) func(Alg) (string, error) {
		return func(a Alg) (string, error) {
			asked = append(asked, a)
			return md5Of(content)(a)
		}
	}

	if !x.Verified("/usr/bin/x", probe("body")) || x.Verified("/usr/bin/x", probe("body2")) {
		t.Error("SHA-256 record: right content must verify, other content must not")
	}

	if len(asked) != 2 || asked[0] != SHA256 {
		t.Errorf("the index must ask for the digest the package recorded, asked %v", asked)
	}

	if _, ok := newRecord(SHA256, sum("short")); ok {
		t.Error("an MD5-length value must not become a SHA-256 record")
	}
}

func TestNewReadsTheSystemPackageDatabases(t *testing.T) {
	x := New()
	if x == nil {
		t.Fatal("New returned nil")
	}

	if runtime.GOOS != "linux" {
		if x.roots.DpkgStatus != "" || x.Verified("/bin/sh", md5Of("sh")) {
			t.Error("outside Linux the index must know no files")
		}

		return
	}

	want := Roots{
		DpkgStatus:    "/var/lib/dpkg/status",
		DpkgStatusDir: "/var/lib/dpkg/status.d",
		DpkgInfo:      "/var/lib/dpkg/info",
		PacmanLocal:   "/var/lib/pacman/local",
	}

	got := x.roots
	if got.DpkgStatus != want.DpkgStatus || got.DpkgStatusDir != want.DpkgStatusDir || got.DpkgInfo != want.DpkgInfo || got.PacmanLocal != want.PacmanLocal {
		t.Errorf("roots = %+v, want the dpkg and pacman system paths", got)
	}

	for _, p := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages.db", "/var/lib/rpm/Packages"} {
		if !slices.Contains(got.RPM, p) {
			t.Errorf("rpm candidates lack %s: %v", p, got.RPM)
		}
	}
}

func TestAnUnreadableDpkgStatusTrustsNothingAndDoesNotFail(t *testing.T) {
	root := t.TempDir()

	// A directory opens but cannot be read as a status file.
	x := NewWithRoots(Roots{DpkgStatus: root, DpkgInfo: filepath.Join(root, "missing")})
	if x.Verified("/usr/bin/ls", md5Of("ls")) {
		t.Error("nothing can be trusted from an unreadable status file")
	}

	x = NewWithRoots(Roots{DpkgStatus: filepath.Join(root, "absent"), DpkgInfo: root})
	if x.Verified("/usr/bin/ls", md5Of("ls")) {
		t.Error("nothing can be trusted without a status file")
	}
}
