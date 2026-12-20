package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// quarantineFile puts a file into quarantine with the add command and returns
// its short ID and the path it was stored at.
func quarantineFile(t *testing.T, env *cliEnv, rel, content string) (shortID, stored string) {
	t.Helper()

	path := env.file(t, rel, content)

	r, err := env.reportOf(t, "quarantine", "add", path)
	if err != nil {
		t.Fatalf("quarantine add: %v", err)
	}

	stored = find(t, r, "Stored as").Value

	list, err := env.reportOf(t, "quarantine", "list")
	if err != nil {
		t.Fatalf("quarantine list: %v", err)
	}

	for _, it := range list.Items {
		if it.Section == "Quarantined files" && strings.Contains(it.Value, path) {
			return it.Label, stored
		}
	}

	t.Fatalf("%s is not in the list: %+v", path, list.Items)

	return "", ""
}

func TestQuarantineListOfAnEmptyQuarantine(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "quarantine", "list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	if got := find(t, r, "Files").Value; got != "none" || r.Headline != "Quarantine is empty" {
		t.Errorf("Files = %q, headline = %q", got, r.Headline)
	}
}

func TestQuarantineAddThenListShowsTheEntry(t *testing.T) {
	env := newCLIEnv(t, "")
	path := env.file(t, "tree/evil.txt", "evil content")

	r, err := env.reportOf(t, "quarantine", "add", path)
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	if r.Headline != "File quarantined" || find(t, r, "Quarantined").Value != path {
		t.Errorf("headline %q, items %+v", r.Headline, r.Items)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the file is still in place: %v", err)
	}

	stored := find(t, r, "Stored as").Value
	if info, err := os.Stat(stored); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the stored copy is missing or readable by others: %v %v", info, err)
	}

	list, err := env.reportOf(t, "quarantine", "list", "--verbose")
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	if list.Headline != "1 file in quarantine" {
		t.Errorf("headline = %q", list.Headline)
	}

	var entry status.Item

	for _, it := range list.Items {
		if it.Section == "Quarantined files" {
			entry = it
		}
	}

	if !strings.Contains(entry.Value, path) || !strings.Contains(entry.Value, manualQuarantineInfo) {
		t.Errorf("entry = %q, want the path and %q", entry.Value, manualQuarantineInfo)
	}

	if !strings.Contains(entry.Detail, "engine manual") || !strings.Contains(entry.Detail, "encrypted true") {
		t.Errorf("entry detail = %q", entry.Detail)
	}
}

func TestQuarantineAddRefusesAMissingFileAndAFolder(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "quarantine", "add", filepath.Join(env.dir, "nope"))
	if !errors.Is(err, errReported) {
		t.Fatalf("missing file: err = %v", err)
	}

	if find(t, r, "File").Value != "cannot be used" || r.Headline != "Nothing was quarantined" {
		t.Errorf("missing file report: %+v", r)
	}

	r, err = env.reportOf(t, "quarantine", "add", env.dir)
	if !errors.Is(err, errReported) {
		t.Fatalf("folder: err = %v", err)
	}

	if find(t, r, "File").Value != "is a folder" {
		t.Errorf("folder report: %+v", r.Items)
	}
}

func TestQuarantineRestoreByShortIDPutsTheFileBack(t *testing.T) {
	env := newCLIEnv(t, "")
	id, _ := quarantineFile(t, env, "tree/evil.txt", "evil content")
	path := filepath.Join(env.dir, "tree", "evil.txt")

	r, err := env.reportOf(t, "quarantine", "restore", id)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}

	if find(t, r, "Restored to").Value != path || r.Headline != "File restored" {
		t.Errorf("restore report: %+v", r)
	}

	if got, err := os.ReadFile(path); err != nil || string(got) != "evil content" {
		t.Errorf("restored content = %q, %v", got, err)
	}

	if n := quarantinedCount(t, env); n != 0 {
		t.Errorf("%d entries left in quarantine after a restore", n)
	}
}

func TestQuarantineRestoreByStoredPath(t *testing.T) {
	env := newCLIEnv(t, "")
	_, stored := quarantineFile(t, env, "tree/evil.txt", "evil content")

	if _, err := env.reportOf(t, "quarantine", "restore", stored); err != nil {
		t.Fatalf("restore by path: %v", err)
	}

	if _, err := os.Stat(filepath.Join(env.dir, "tree", "evil.txt")); err != nil {
		t.Errorf("the file was not restored: %v", err)
	}
}

func TestQuarantineRestoreRefusesToOverwriteWithoutForce(t *testing.T) {
	env := newCLIEnv(t, "")
	id, _ := quarantineFile(t, env, "tree/evil.txt", "evil content")
	path := env.file(t, "tree/evil.txt", "new owner content")

	r, err := env.reportOf(t, "quarantine", "restore", id)
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if find(t, r, "Restore").Value != "failed" || r.Headline != "Nothing was restored" {
		t.Errorf("report: %+v", r)
	}

	if got, _ := os.ReadFile(path); string(got) != "new owner content" {
		t.Errorf("the existing file was overwritten: %q", got)
	}

	if n := quarantinedCount(t, env); n != 1 {
		t.Errorf("entry count = %d, a refused restore must keep it", n)
	}

	if _, err := env.reportOf(t, "quarantine", "restore", id, "--force"); err != nil {
		t.Fatalf("restore --force: %v", err)
	}

	if got, _ := os.ReadFile(path); string(got) != "evil content" {
		t.Errorf("after --force the content = %q", got)
	}
}

func TestQuarantineRestoreToAnotherPathKeepsTheEvidence(t *testing.T) {
	env := newCLIEnv(t, "")
	id, _ := quarantineFile(t, env, "tree/evil.txt", "evil content")
	dest := filepath.Join(env.dir, "export", "copy.txt")

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "quarantine", "restore", id, "--to", dest)
	if err != nil {
		t.Fatalf("restore --to: %v", err)
	}

	if r.Headline != "File exported for analysis" {
		t.Errorf("headline = %q", r.Headline)
	}

	if got, err := os.ReadFile(dest); err != nil || string(got) != "evil content" {
		t.Errorf("exported content = %q, %v", got, err)
	}

	note, err := os.ReadFile(dest + ".original-path.txt")
	if err != nil || !strings.Contains(string(note), filepath.Join(env.dir, "tree", "evil.txt")) {
		t.Errorf("original path note = %q, %v", note, err)
	}

	if _, err := os.Stat(filepath.Join(env.dir, "tree", "evil.txt")); !os.IsNotExist(err) {
		t.Errorf("--to put the file back at its original path: %v", err)
	}

	if n := quarantinedCount(t, env); n != 1 {
		t.Errorf("entry count = %d, an export must keep the entry", n)
	}

	r, err = env.reportOf(t, "quarantine", "restore", id, "--to", dest)
	if !errors.Is(err, errReported) || find(t, r, "Export").Value != "failed" {
		t.Errorf("a second export over the first: err %v, report %+v", err, r.Items)
	}
}

func TestQuarantineRestoreAllowCombinedWithToIsAUsageError(t *testing.T) {
	env := newCLIEnv(t, "")

	_, err := env.runCLI(t, "quarantine", "restore", "abcd", "--to", filepath.Join(env.dir, "x"), "--allow")

	var usage usageError
	if !errors.As(err, &usage) {
		t.Fatalf("err = %v, want a usage error", err)
	}
}

func TestQuarantineRestoreWithAllowLeavesTheFileAloneNextTime(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Hex(malwareBody), malwareName)

	id, _ := quarantineFile(t, env, "tree/evil.txt", malwareBody)

	if _, err := env.reportOf(t, "quarantine", "restore", id, "--allow"); err != nil {
		t.Fatalf("restore --allow: %v", err)
	}

	list, err := env.reportOf(t, "allow", "list")
	if err != nil {
		t.Fatalf("allow list: %v", err)
	}

	if !strings.Contains(listValues(list), filepath.Join(env.dir, "tree", "evil.txt")) {
		t.Errorf("the restored file is not on the allowlist: %+v", list.Items)
	}

	scan, err := env.reportOf(t, "scan", filepath.Join(env.dir, "tree"))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	if scan.Headline != "No threats found" {
		t.Errorf("an allowed file was flagged again: %q", scan.Headline)
	}
}

func listValues(r status.Report) string {
	var sb strings.Builder

	for _, it := range r.Items {
		sb.WriteString(it.Label + " " + it.Value + "\n")
	}

	return sb.String()
}

func TestQuarantineRestoreOfAnUnknownEntry(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "quarantine", "restore", "deadbeef")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if find(t, r, "Entry").Value != "not found" || r.Headline != "Nothing was restored" {
		t.Errorf("report: %+v", r)
	}
}

func TestQuarantineRemoveNeedsForce(t *testing.T) {
	env := newCLIEnv(t, "")
	id, stored := quarantineFile(t, env, "tree/evil.txt", "evil content")

	r, err := env.reportOf(t, "quarantine", "remove", id)
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if find(t, r, "Delete").Value != "not confirmed" || r.Headline != "Nothing was removed" {
		t.Errorf("report: %+v", r)
	}

	if _, err := os.Stat(stored); err != nil {
		t.Errorf("an unconfirmed remove deleted the entry: %v", err)
	}

	r, err = env.reportOf(t, "quarantine", "remove", id, "--force")
	if err != nil {
		t.Fatalf("remove --force: %v", err)
	}

	if r.Headline != "Quarantined file deleted" {
		t.Errorf("headline = %q", r.Headline)
	}

	if _, err := os.Stat(stored); !os.IsNotExist(err) {
		t.Errorf("the stored file is still there: %v", err)
	}

	if n := quarantinedCount(t, env); n != 0 {
		t.Errorf("%d entries left", n)
	}
}

func TestQuarantineRemoveOfAnUnknownEntry(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "quarantine", "remove", "deadbeef", "--force")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want errReported", err)
	}

	if find(t, r, "Entry").Value != "not found" || r.Headline != "Nothing was removed" {
		t.Errorf("report: %+v", r)
	}
}
