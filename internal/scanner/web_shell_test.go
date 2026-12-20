package scanner

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestWebshellHeuristicRunsOnlyWhenEnabledAndStaysHeuristic(t *testing.T) {
	f := newEngineFixture(t, nil)

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	shell := []byte(`<?php eval($_POST['x']);`)

	res, _ := e.ScanHeuristics(context.Background(), bytes.NewReader(shell), "/srv/a.php")
	if len(res) != 0 {
		t.Fatalf("scoring must stay off unless enabled_heuristics has webshell: %+v", res)
	}

	f.cfg.Scanner.EnabledHeuristics = []string{"webshell"}
	f.cfg.Scanner.HexDepth = 4096

	res, err = e.ScanHeuristics(context.Background(), bytes.NewReader(shell), "/srv/a.php")
	if err != nil || len(res) != 1 || res[0].SignatureType != "WEBSHELL" || res[0].SignatureName != "Score.PHP.WebShell" {
		t.Fatalf("webshell hit: %+v err=%v", res, err)
	}

	if TierOf("WEBSHELL") != TierHeuristic {
		t.Fatal("a score is a guess: it must stay alert-only")
	}

	if !strings.HasPrefix(res[0].DetectionID, "webshell.php.") {
		t.Fatalf("detection id = %q", res[0].DetectionID)
	}
}

func TestTrustedZoneStillScoresScriptsButNotBinaries(t *testing.T) {
	f := newEngineFixture(t, nil)
	f.cfg.Scanner.EnabledHeuristics = []string{"webshell"}
	f.cfg.Scanner.HexDepth = 4096

	e, err := NewLMDSignatureScanner(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx := withTrustedZone(context.Background())
	shell := []byte(`<?php eval($_POST['x']);`)

	if res, _ := e.ScanHeuristics(ctx, bytes.NewReader(shell), "/home/dev/Games/save.php"); len(res) != 1 {
		t.Errorf("a web shell inside a trusted zone was not scored: %+v", res)
	}

	// A binary that merely carries script markers in its resources.
	binary := append(append([]byte("MZ"), bytes.Repeat([]byte{0x90}, 128)...), append([]byte("<?xml "), shell...)...)

	if res, _ := e.ScanHeuristics(ctx, bytes.NewReader(binary), "/home/dev/Games/game.exe"); len(res) != 0 {
		t.Errorf("a binary in a trusted zone was scored: %+v", res)
	}
}
