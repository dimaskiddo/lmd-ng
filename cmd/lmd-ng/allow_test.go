package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

func TestAFailedAllowChangeFailsAndReleasesTheLock(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	if err := os.WriteFile(cfgPath, []byte("app:\n  base_path: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var err error

	cfgMgr, err = config.NewConfigManager(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cmd := allowRemoveCmd()

	err = cmd.RunE(cmd, []string{"nosuchid"})

	var plain plainError
	if !errors.As(err, &plain) {
		t.Fatalf("err = %v, want a plain message that main prints and exits on", err)
	}

	unlock, lockErr := util.Lock(allowlist.Path(cfgMgr.GetConfig())+".lock", 200*time.Millisecond)
	if lockErr != nil {
		t.Fatalf("the failed command left the allowlist locked: %v", lockErr)
	}

	unlock()
}
