package trust

import (
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sum(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func fixture(t *testing.T) *Index {
	t.Helper()

	root := t.TempDir()

	info := filepath.Join(root, "info")
	os.MkdirAll(info, 0o755)
	os.WriteFile(filepath.Join(info, "wine:amd64.md5sums"),
		[]byte(sum("kernel32 body")+"  usr/lib/x86_64-linux-gnu/wine/kernel32.dll\n"+sum("ls body")+"  bin/ls\n"), 0o644)
	os.WriteFile(filepath.Join(root, "status"), []byte("Package: wine\n"), 0o644)

	pac := filepath.Join(root, "local", "wine-9-1")
	os.MkdirAll(pac, 0o755)
	f, _ := os.Create(filepath.Join(pac, "mtree"))
	gz := gzip.NewWriter(f)
	gz.Write([]byte("#mtree\n/set type=file uid=0\n./usr/share/my\\040dir/file.txt time=1.0 size=4 md5digest=" + sum("spaced") + " sha256digest=00\n./usr/bin time=1.0 type=dir\n"))
	gz.Close()
	f.Close()

	return NewWithRoots(info, filepath.Join(root, "status"), filepath.Join(root, "local"))
}

func md5Of(content string) func() (string, error) {
	return func() (string, error) { return sum(content), nil }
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
	x.Verified("/var/www/upload.php", func() (string, error) { called = true; return "", nil })

	if called {
		t.Error("the file must not be hashed when no package owns the path")
	}
}

func TestIndexFollowsPackageDatabaseChanges(t *testing.T) {
	x := fixture(t)

	if x.Verified("/usr/bin/new-tool", md5Of("new")) {
		t.Fatal("unknown file trusted")
	}

	os.WriteFile(filepath.Join(x.dpkgInfo, "newpkg.md5sums"), []byte(sum("new")+"  usr/bin/new-tool\n"), 0o644)
	future := x.cur.Load().stamp.Add(2 * recheckEvery)
	os.Chtimes(x.dpkgStatus, future, future)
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

	bad := filepath.Join(filepath.Dir(x.dpkgStatus), "local", "broken-1")
	os.MkdirAll(bad, 0o755)
	os.WriteFile(filepath.Join(bad, "mtree"), []byte("not gzip at all"), 0o644)

	if !x.Verified("/usr/lib/x86_64-linux-gnu/wine/kernel32.dll", md5Of("kernel32 body")) {
		t.Error("one damaged list must not hide the others")
	}
}
