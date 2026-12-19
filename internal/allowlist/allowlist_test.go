package allowlist

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeSample(t *testing.T, name, content string) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestAllowFileMatchesByContentNotName(t *testing.T) {
	d := &Data{}
	p := writeSample(t, "tool.exe", "harmless but pattern-matched")

	entry, err := d.AddFile(p)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte("harmless but pattern-matched"))
	want := hex.EncodeToString(sum[:])

	if entry.SHA256 != want || entry.ID != want[:12] || entry.Size != 28 {
		t.Fatalf("entry = %+v", entry)
	}

	m := d.Matcher()
	if !m.HasFiles() || !m.HasFile(want, 28) {
		t.Error("allowed content not recognised")
	}
	if m.HasFile(want, 29) || m.HasFile("00", 28) {
		t.Error("a different size or hash must not match")
	}

	again, _ := d.AddFile(p)
	if again.ID != entry.ID || len(d.Files) != 1 {
		t.Error("allowing the same content twice must not duplicate it")
	}
}

func TestAddFileRefusesNonRegularFiles(t *testing.T) {
	if _, err := (&Data{}).AddFile(t.TempDir()); err == nil {
		t.Error("a directory cannot be allowed")
	}
	if _, err := (&Data{}).AddFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing file cannot be allowed")
	}
}

func TestSaveLoadRoundTripAndMissingFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")

	d, err := Load(file)
	if err != nil || len(d.Entries()) != 0 {
		t.Fatalf("missing file must load as empty: %+v %v", d, err)
	}

	d.AddFile(writeSample(t, "a", "a"))
	d.AddSignature("Win.Test.*")
	d.AddBurstPath("/srv/backups/**")

	if err := d.Save(file); err != nil {
		t.Fatal(err)
	}

	back, err := Load(file)
	if err != nil || len(back.Entries()) != 3 {
		t.Fatalf("round trip lost entries: %+v %v", back, err)
	}

	os.WriteFile(file, []byte("{not json"), 0o644)
	if _, err := Load(file); err == nil || !strings.Contains(err.Error(), file) {
		t.Errorf("a corrupt allowlist must be an error naming the file, got %v", err)
	}
}

func TestSignatureGlobsAndValidation(t *testing.T) {
	d := &Data{}

	if err := d.AddSignature("Heuristics.[bad"); err == nil {
		t.Error("an invalid pattern must be rejected")
	}
	if err := d.AddSignature(""); err == nil {
		t.Error("an empty pattern would match nothing useful and must be rejected")
	}

	d.AddSignature("Win.Packed.*")
	d.AddSignature("Win.Packed.*")

	m := d.Matcher()
	if len(d.Signatures) != 1 || !m.IgnoresSignature("Win.Packed.UPX") || m.IgnoresSignature("Win.Trojan.X") {
		t.Errorf("signature matching wrong: %v", d.Signatures)
	}
}

func TestRemoveByIDAndUniquePrefix(t *testing.T) {
	d := &Data{}
	entry, _ := d.AddFile(writeSample(t, "a", "content a"))
	d.AddSignature("Sig.*")
	d.AddBurstPath("/x/**")

	if _, err := d.Remove("zz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
	if _, err := d.Remove(entry.ID[:3]); !errors.Is(err, ErrNotFound) {
		t.Errorf("a prefix under 4 characters must not match: %v", err)
	}

	if e, err := d.Remove(entry.ID[:6]); err != nil || e.Kind != "file" || len(d.Files) != 0 {
		t.Errorf("remove by prefix: %+v %v", e, err)
	}
	if _, err := d.Remove("sig:Sig.*"); err != nil || len(d.Signatures) != 0 {
		t.Errorf("remove signature: %v", err)
	}
	if _, err := d.Remove("burst:/x/**"); err != nil || len(d.BurstPaths) != 0 {
		t.Errorf("remove burst path: %v", err)
	}
}

func TestNilMatcherAllowsNothing(t *testing.T) {
	var m *Matcher
	if m.HasFiles() || m.HasFile("a", 1) || m.IgnoresSignature("x") {
		t.Error("nil matcher must allow nothing")
	}
}

func TestAddHashReportsWhetherItAddedAnything(t *testing.T) {
	d := &Data{}
	sum := strings.Repeat("ab", 32)

	if _, added := d.AddHash(sum, 10, "/x"); !added {
		t.Fatal("first add must report added")
	}

	if _, added := d.AddHash(sum, 10, "/y"); added || len(d.Files) != 1 {
		t.Errorf("same content added twice: %+v", d.Files)
	}
}

func TestUpdateKeepsEveryConcurrentChange(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")

	var wg sync.WaitGroup

	for i := range 8 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			err := Update(file, func(d *Data) error { return d.AddSignature(fmt.Sprintf("Sig.%d", i)) })
			if err != nil {
				t.Error(err)
			}
		}()
	}

	wg.Wait()

	d, err := Load(file)
	if err != nil || len(d.Signatures) != 8 {
		t.Fatalf("signatures %v err %v, want all 8 changes kept", d.Signatures, err)
	}
}

func TestUpdateTakesOverAnAbandonedLock(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")
	lockFile := file + ".lock"

	os.WriteFile(lockFile, nil, 0o600)
	old := time.Now().Add(-time.Hour)
	os.Chtimes(lockFile, old, old)

	if err := Update(file, func(d *Data) error { return d.AddSignature("X") }); err != nil {
		t.Fatalf("stale lock blocked the update: %v", err)
	}
}

func TestLoadRefusesWorldWritableFileWhenRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the ownership check only applies to root")
	}

	file := filepath.Join(t.TempDir(), "allowlist.json")
	os.WriteFile(file, []byte("{}"), 0o666)
	os.Chmod(file, 0o666)

	if _, err := Load(file); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err = %v, want ErrUntrusted", err)
	}
}

func TestHandEditedUppercaseHashStillMatches(t *testing.T) {
	d := &Data{Files: []FileEntry{{ID: "x", SHA256: "ABCDEF0123", Size: 7}}}

	if !d.Matcher().HasFile("abcdef0123", 7) {
		t.Fatal("an uppercase hash in allowlist.json never matched the lowercase digest")
	}
}
