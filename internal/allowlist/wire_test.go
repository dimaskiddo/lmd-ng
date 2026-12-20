package allowlist

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sumA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const sumB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestWireRoundTripKeepsWhatWasAllowed(t *testing.T) {
	d := &Data{Files: []FileEntry{{SHA256: sumA, Size: 10}}, Signatures: []string{"php.*"}}

	raw, err := EncodeWire(d.Wire())
	if err != nil {
		t.Fatal(err)
	}

	m, err := DecodeWire(raw)
	if err != nil {
		t.Fatal(err)
	}

	if !m.HasFile(sumA, 10) || m.HasFile(sumA, 11) || m.HasFile(sumB, 10) {
		t.Error("the file must match by hash and size only")
	}

	if !m.IgnoresSignature("php.shell") || m.IgnoresSignature("js.shell") {
		t.Error("signature patterns were not kept")
	}
}

func TestDecodeWireRefusesWhatCannotBeTrusted(t *testing.T) {
	for name, payload := range map[string]string{
		"not json":      `{`,
		"short hash":    `{"files":[{"sha256":"abcd","size":1}]}`,
		"negative size": `{"files":[{"sha256":"` + sumA + `","size":-1}]}`,
		"bad pattern":   `{"signatures":["[a-"]}`,
		"long pattern":  `{"signatures":["` + strings.Repeat("a", 600) + `"]}`,
	} {
		if _, err := DecodeWire([]byte(payload)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	if _, err := DecodeWire(make([]byte, WireMax+1)); err == nil {
		t.Error("an oversized payload was accepted")
	}
}

func TestUnionAnswersForEveryPart(t *testing.T) {
	a := (&Data{Files: []FileEntry{{SHA256: sumA, Size: 1}}}).Matcher()
	b := (&Data{Signatures: []string{"x.*"}}).Matcher()

	u := Union(nil, a, b)

	if !u.HasFiles() || !u.HasFile(sumA, 1) || u.HasFile(sumB, 1) || !u.IgnoresSignature("x.y") || u.IgnoresSignature("z") {
		t.Error("union does not combine its parts")
	}

	if Union(nil, nil) != nil || Union(a) != a {
		t.Error("a union of nothing is nil and of one part is that part")
	}
}

func TestWatcherRereadsOnlyWhenTheFileChanges(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")
	w := NewWatcher(file)

	if d, v := w.Current(); len(d.Files) != 0 || v != 0 {
		t.Fatalf("missing file: %v version %d", d, v)
	}

	if err := (&Data{Files: []FileEntry{{SHA256: sumA, Size: 1}}}).Save(file); err != nil {
		t.Fatal(err)
	}

	d, v1 := w.Current()
	if len(d.Files) != 1 || v1 == 0 {
		t.Fatalf("after the file appeared: %v version %d", d, v1)
	}

	if _, v := w.Current(); v != v1 {
		t.Error("version changed although the file did not")
	}

	if err := (&Data{}).Save(file); err != nil {
		t.Fatal(err)
	}

	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(file, later, later); err != nil {
		t.Fatal(err)
	}

	if d, v := w.Current(); len(d.Files) != 0 || v == v1 {
		t.Errorf("a changed file must be re-read: %v version %d", d, v)
	}

	os.Remove(file)

	if d, _ := w.Current(); len(d.Files) != 0 {
		t.Error("a removed file means an empty list")
	}
}

func TestWatcherKeepsTheListWhenTheFileCannotBeChecked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can look into any folder")
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "allowlist.json")

	if err := (&Data{Files: []FileEntry{{SHA256: sumA, Size: 1}}}).Save(file); err != nil {
		t.Fatal(err)
	}

	w := NewWatcher(file)
	_, v1 := w.Current()

	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)

	if d, v := w.Current(); len(d.Files) != 1 || v != v1 {
		t.Errorf("a file that cannot be checked must keep the previous list: %v version %d", d, v)
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	if d, v := w.Current(); len(d.Files) != 0 || v == v1 {
		t.Errorf("a removed file means an empty list: %v version %d", d, v)
	}
}

func TestEncodeWireRefusesMoreEntriesThanAServerTakes(t *testing.T) {
	if _, err := EncodeWire(Wire{Files: make([]WireFile, maxWireEntries+1)}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}
