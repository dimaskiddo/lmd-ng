package scanner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
)

type cleanEnv struct {
	cfg  *config.Config
	qm   *quarantine.QuarantineManager
	work string
}

func newCleanEnv(t *testing.T, rule string) *cleanEnv {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.App.SignaturesDir = filepath.Join(root, "sigs")
	cfg.Quarantine = config.QuarantineConfig{Enabled: true, Clean: true, Path: filepath.Join(root, "q"), MaxFileSize: "1M"}
	cfg.Scanner.HeuristicAction = "alert"

	if err := os.MkdirAll(cfg.CleanRulesDir(), 0o755); err != nil {
		t.Fatal(err)
	}

	if rule != "" {
		if err := os.WriteFile(filepath.Join(cfg.CleanRulesDir(), "php.inject.n1zb"), []byte(rule), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}

	return &cleanEnv{cfg: cfg, qm: quarantine.NewQuarantineManager(&cfg.Quarantine), work: work}
}

func (e *cleanEnv) file(t *testing.T, content string) string {
	t.Helper()

	p := filepath.Join(e.work, "page.php")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return p
}

const stripEvilRule = "#!/usr/bin/env bash\nsed -i -e 's/EVIL//g' \"$1\"\n"

// rescanner reports a detection while a file still holds any of the markers.
func rescanner(markers ...string) FileScanFunc {
	return func(_ context.Context, path string) ([]*ScanResult, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}

		for _, m := range markers {
			if bytes.Contains(data, []byte(m)) {
				return []*ScanResult{{SignatureName: "Still." + m, SignatureType: "HEX"}}, nil
			}
		}

		return nil, nil
	}
}

func hexHit() []*ScanResult {
	return []*ScanResult{{SignatureName: "{HEX}php.inject.n1zb.577", SignatureType: "HEX"}}
}

func TestRespondCleansAPatternHitThatHasARule(t *testing.T) {
	e := newCleanEnv(t, stripEvilRule)
	path := e.file(t, "<?php\nEVIL\necho 1;\n")
	rn := &recordNotifier{}

	got := Respond(context.Background(), e.cfg, e.qm, rn, path, hexHit(), rescanner("EVIL"))
	if got != ActionCleaned {
		t.Fatalf("action = %v", got)
	}

	if b, _ := os.ReadFile(path); string(b) != "<?php\n\necho 1;\n" {
		t.Fatalf("file = %q", b)
	}

	if len(rn.got) != 1 || !rn.got[0].Cleaned || rn.got[0].Quarantined {
		t.Fatalf("notified %+v", rn.got)
	}

	if list, _ := e.qm.List(context.Background()); len(list) != 1 || !list[0].Cleaned {
		t.Fatalf("the infected original must be kept: %+v", list)
	}
}

func TestRespondNeverCleansAHashHit(t *testing.T) {
	e := newCleanEnv(t, stripEvilRule)
	path := e.file(t, "EVIL\n")
	hash := []*ScanResult{{SignatureName: "{MD5}php.inject.n1zb.9", SignatureType: "MD5"}}

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, hash, rescanner("EVIL")); got != ActionQuarantined {
		t.Fatalf("action = %v", got)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file must have been moved to quarantine")
	}

	if list, _ := e.qm.List(context.Background()); len(list) != 1 || list[0].Cleaned {
		t.Fatalf("entries = %+v", list)
	}
}

func TestRespondDoesNotCleanWhereTheCopyWouldBeCheckedLess(t *testing.T) {
	e := newCleanEnv(t, stripEvilRule)
	e.cfg.Scanner.HashAllowlistPaths = []string{e.cfg.Quarantine.Path}
	path := e.file(t, "EVIL\n")

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, hexHit(), rescanner("EVIL")); got != ActionNone {
		t.Fatalf("action = %v", got)
	}

	if b, _ := os.ReadFile(path); string(b) != "EVIL\n" {
		t.Fatalf("the file was changed: %q", b)
	}
}

func TestRespondFallsBackWhenTheCleanedCopyStillMatches(t *testing.T) {
	// A pattern match stays alert-only, untouched.
	e := newCleanEnv(t, stripEvilRule)
	path := e.file(t, "EVIL OTHER\n")

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, hexHit(), rescanner("EVIL", "OTHER")); got != ActionNone {
		t.Fatalf("pattern hit: action = %v", got)
	}

	if b, _ := os.ReadFile(path); string(b) != "EVIL OTHER\n" {
		t.Fatalf("the file was changed: %q", b)
	}

	if list, _ := e.qm.List(context.Background()); len(list) != 0 {
		t.Fatalf("a failed clean left %d quarantine entries", len(list))
	}
}

func TestRespondDoesNotCleanWithoutARuleOrWhenOff(t *testing.T) {
	e := newCleanEnv(t, "")
	path := e.file(t, "EVIL\n")

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, hexHit(), rescanner("EVIL")); got != ActionNone {
		t.Fatalf("no rule: action = %v", got)
	}

	e = newCleanEnv(t, stripEvilRule)
	e.cfg.Quarantine.Clean = false
	path = e.file(t, "EVIL\n")

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, hexHit(), rescanner("EVIL")); got != ActionNone {
		t.Fatalf("clean off: action = %v", got)
	}

	if b, _ := os.ReadFile(path); string(b) != "EVIL\n" {
		t.Fatalf("the file was changed: %q", b)
	}

	// Without a rescan there is no way to confirm the result.
	e = newCleanEnv(t, stripEvilRule)
	path = e.file(t, "EVIL\n")

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, hexHit(), nil); got != ActionNone {
		t.Fatalf("no rescan: action = %v", got)
	}
}

func TestRespondNeverCleansAnArchive(t *testing.T) {
	e := newCleanEnv(t, stripEvilRule)
	path := e.file(t, "EVIL\n")

	inZip := []*ScanResult{{SignatureName: "{HEX}php.inject.n1zb.577", SignatureType: "HEX", DetectionID: "archive:x.php :: hex.abc"}}

	if got := Respond(context.Background(), e.cfg, e.qm, nil, path, inZip, rescanner("EVIL")); got != ActionNone {
		t.Fatalf("action = %v", got)
	}

	if b, _ := os.ReadFile(path); string(b) != "EVIL\n" {
		t.Fatalf("the file was changed: %q", b)
	}
}

func TestNewDetectionFollowsTheAction(t *testing.T) {
	for action, want := range map[Action][2]bool{ActionNone: {false, false}, ActionQuarantined: {true, false}, ActionCleaned: {false, true}} {
		d := NewDetection("/x", hexHit(), action)
		if d.Quarantined != want[0] || d.Cleaned != want[1] {
			t.Errorf("action %v: %+v", action, d)
		}
	}
}
