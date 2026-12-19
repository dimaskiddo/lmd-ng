package scanner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestResultCacheGenerationAndEviction(t *testing.T) {
	c := NewResultCache(2)
	a, b, d := FileKey{Ino: 1}, FileKey{Ino: 2}, FileKey{Ino: 3}

	if c.Clean(a, 1) {
		t.Fatal("empty cache hit")
	}

	c.MarkClean(a, 1)
	c.MarkClean(b, 1)

	if !c.Clean(a, 1) {
		t.Fatal("recorded file missed")
	}
	if c.Clean(a, 2) {
		t.Fatal("a new signature generation must invalidate the verdict")
	}

	c.MarkClean(a, 1)
	c.MarkClean(d, 1) // evicts b, the least recently used

	if c.Clean(b, 1) {
		t.Error("least recently used entry was not evicted")
	}
	if !c.Clean(a, 1) || !c.Clean(d, 1) {
		t.Error("recent entries were evicted")
	}

	if hits, misses := c.Stats(); hits == 0 || misses == 0 {
		t.Errorf("stats = %d hits %d misses", hits, misses)
	}
}

func TestNilResultCacheNeverHits(t *testing.T) {
	var c *ResultCache
	c.MarkClean(FileKey{Ino: 1}, 1)

	if c.Clean(FileKey{Ino: 1}, 1) || NewResultCache(0) != nil {
		t.Fatal("a disabled cache must never hit")
	}
}

func TestKeyOfChangesWhenFileChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no stable file identity on Windows")
	}

	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("one"), 0o644)

	stat := func() FileKey {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}

		k, ok := KeyOf(info)
		if !ok {
			t.Fatal("no key on this platform")
		}

		return k
	}

	before := stat()
	if again := stat(); again != before {
		t.Fatal("key of an untouched file is not stable")
	}

	time.Sleep(10 * time.Millisecond)
	os.WriteFile(p, []byte("two!"), 0o644)

	if stat() == before {
		t.Fatal("key did not change after the file was rewritten")
	}

	// mtime forged back: ctime must still give the change away.
	old := time.Unix(1_000_000, 0)
	os.WriteFile(p, []byte("evil"), 0o644)
	forged := stat()
	os.Chtimes(p, old, old)

	if stat().CtimeNs == forged.CtimeNs {
		t.Error("ctime did not move when mtime was reset")
	}
}

func TestAFileChangedJustNowIsNotCached(t *testing.T) {
	now := time.Now()

	if (FileKey{CtimeNs: now.Add(-500 * time.Millisecond).UnixNano()}).Settled(now) {
		t.Error("a file changed half a second ago was treated as settled")
	}

	if !(FileKey{CtimeNs: now.Add(-time.Minute).UnixNano()}).Settled(now) {
		t.Error("a file unchanged for a minute was not treated as settled")
	}
}
