package monitor

import (
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestAllowedBurstPathsFollowTheAllowlist(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.BasePath = t.TempDir()

	paths := allowedBurstPaths(cfg)

	if paths().Match("/srv/shared/a.docx") {
		t.Fatal("no allowlist yet, but a path was excluded")
	}

	d := &allowlist.Data{}
	if err := d.AddBurstPath("/srv/shared/**"); err != nil {
		t.Fatal(err)
	}

	if err := d.Save(allowlist.Path(cfg)); err != nil {
		t.Fatal(err)
	}

	// A fresh reader sees the file; the running one re-checks at most once a minute.
	fresh := allowedBurstPaths(cfg)()

	if !fresh.Match("/srv/shared/a.docx") || fresh.Match("/home/u/a.docx") {
		t.Error("the excluded path must match, and nothing else")
	}
}
