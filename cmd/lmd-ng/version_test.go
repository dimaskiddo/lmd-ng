package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

func TestVersionReportsTheBuild(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "version")
	if err != nil {
		t.Fatalf("version: %v", err)
	}

	if r.Verdict != status.Succeeded || !strings.HasSuffix(r.Headline, "v"+version) {
		t.Errorf("verdict %q, headline %q", r.Verdict, r.Headline)
	}

	for label, want := range map[string]string{
		"Version":  version,
		"Commit":   commit,
		"Go":       runtime.Version(),
		"Platform": runtime.GOOS + "/" + runtime.GOARCH,
	} {
		if got := find(t, r, label).Value; got != want {
			t.Errorf("%s = %q, want %q", label, got, want)
		}
	}
}

func TestVersionTextAndAnArgumentIsRefused(t *testing.T) {
	env := newCLIEnv(t, "")

	out, err := env.runCLI(t, "version", "--no-color")
	if err != nil || !strings.Contains(out, "Linux Malware Detect Next Generation") {
		t.Errorf("text output %q, err %v", out, err)
	}

	if _, err := env.runCLI(t, "version", "extra"); err == nil {
		t.Error("version accepted an argument")
	}
}
