package main

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/status"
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

	allowAdmin(t)

	cmd := allowRemoveCmd()

	err = cmd.RunE(cmd, []string{"nosuchid"})

	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want the failure already shown in the report", err)
	}

	unlock, lockErr := util.Lock(allowlist.Path(cfgMgr.GetConfig())+".lock", 200*time.Millisecond)
	if lockErr != nil {
		t.Fatalf("the failed command left the allowlist locked: %v", lockErr)
	}

	unlock()
}

// serveDBSFor starts a database server on the install's unix socket and stops
// it when the test ends.
func serveDBSFor(t *testing.T, env *cliEnv) {
	t.Helper()

	mgr, err := config.NewConfigManager(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := mgr.GetConfig()

	if err := config.EnsureDirectories(cfg); err != nil {
		t.Fatal(err)
	}

	if err := protocol.EnsureCerts(cfg); err != nil {
		t.Fatal(err)
	}

	engine, err := scanner.NewLMDSignatureScanner(cfg)
	if err != nil {
		t.Fatal(err)
	}

	server, err := dbs.NewServer(cfg, []scanner.SignatureEngine{engine})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = server.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		server.Shutdown()
		<-done
	})
}

func md5Of(content string) string {
	sum := md5.Sum([]byte(content))

	return hex.EncodeToString(sum[:])
}

func TestAllowFileSignatureAndBurstAreKeptAndListed(t *testing.T) {
	env := newCLIEnv(t, "")
	victim := env.file(t, "www/page.php", "<?php echo 1;")

	for _, args := range [][]string{
		{"allow", "file", "--yes", victim},
		{"allow", "signature", "php.shell.*"},
		{"allow", "burst", "/srv/backups/*"},
	} {
		r, err := env.reportOf(t, args...)
		if err != nil || r.Verdict != status.Succeeded {
			t.Fatalf("%v: verdict %q, err %v", args, r.Verdict, err)
		}

		if got := find(t, r, "Database server").Value; !strings.Contains(got, "not running") {
			t.Errorf("%v: database server item = %q, want it not running", args, got)
		}
	}

	cfg := mustConfig(t, env)

	d, err := allowlist.Load(allowlist.Path(cfg))
	if err != nil {
		t.Fatal(err)
	}

	kinds := map[string]string{}
	for _, e := range d.Entries() {
		kinds[string(e.Kind)] = e.Value
	}

	if len(kinds) != 3 || kinds["signature"] != "php.shell.*" || kinds["ransomware-check path"] != "/srv/backups/*" {
		t.Fatalf("stored entries = %v, want one file, one signature and one burst path", kinds)
	}

	list, err := env.reportOf(t, "allow", "list")
	if err != nil || len(list.Items) != 3 {
		t.Fatalf("list: %d items, err %v; want 3", len(list.Items), err)
	}

	id := list.Items[0].Label

	rm, err := env.reportOf(t, "allow", "remove", id)
	if err != nil || rm.Verdict != status.Succeeded {
		t.Fatalf("remove %s: %q, %v", id, rm.Verdict, err)
	}

	if after, _ := env.reportOf(t, "allow", "list"); len(after.Items) != 2 {
		t.Errorf("after remove %d entries remain, want 2", len(after.Items))
	}
}

func TestAllowListWithNothingAllowedSaysSo(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "allow", "list")
	if err != nil || find(t, r, "Entries").Value != "none" || r.Headline != "Nothing is allowed" {
		t.Errorf("report = %+v, err %v", r, err)
	}
}

func TestAllowRemoveOfAnUnknownIDFailsWithAHint(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "allow", "remove", "nosuchid")
	if !errors.Is(err, errReported) {
		t.Fatalf("err = %v, want the reported failure", err)
	}

	if it := find(t, r, "Change"); it.Fix != "See the IDs with: lmd-ng allow list" {
		t.Errorf("fix = %q", it.Fix)
	}
}

func TestAllowSignatureThatMatchesEverythingNeedsYes(t *testing.T) {
	env := newCLIEnv(t, "")

	r, err := env.reportOf(t, "allow", "signature", "*")
	if !errors.Is(err, errReported) || find(t, r, "Signature").Value != "matches every signature" {
		t.Fatalf("err = %v, report = %+v; want the refusal", err, r)
	}

	if list, _ := env.reportOf(t, "allow", "list"); len(list.Items) != 2 || list.Headline != "Nothing is allowed" {
		t.Errorf("the refused pattern was stored: %+v", list.Items)
	}

	if r, err := env.reportOf(t, "allow", "signature", "*", "--yes"); err != nil || r.Verdict != status.Succeeded {
		t.Errorf("with --yes: %q, %v", r.Verdict, err)
	}
}

func TestAllowFileCheckedAgainstTheDatabaseServer(t *testing.T) {
	const evil = "<?php evil_payload();"

	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Of(evil), "php.evil.1")
	bad := env.file(t, "www/bad.php", evil)
	good := env.file(t, "www/good.php", "<?php echo 'hello';")

	serveDBSFor(t, env)

	t.Run("known malware is refused", func(t *testing.T) {
		r, err := env.reportOf(t, "allow", "file", bad)
		if !errors.Is(err, errReported) || !strings.Contains(find(t, r, "File").Value, "php.evil.1") {
			t.Fatalf("err = %v, report = %+v; want a refusal naming the signature", err, r.Items)
		}

		if list, _ := env.reportOf(t, "allow", "list"); list.Headline != "Nothing is allowed" {
			t.Errorf("the refused file was stored: %+v", list.Items)
		}
	})

	t.Run("a clean file is allowed and the server told", func(t *testing.T) {
		r, err := env.reportOf(t, "allow", "file", good)
		if err != nil || find(t, r, "Database server").Value != "told to read the change" {
			t.Fatalf("err = %v, report = %+v", err, r.Items)
		}
	})

	t.Run("yes overrides the match", func(t *testing.T) {
		if r, err := env.reportOf(t, "allow", "file", bad, "--yes"); err != nil || r.Verdict != status.Succeeded {
			t.Errorf("--yes: %q, %v", r.Verdict, err)
		}
	})
}

func TestAllowFileWithTheServerDownFailsAtOnce(t *testing.T) {
	env := newCLIEnv(t, "")
	env.seedSignature(t, md5Of("x"), "Some.Signature")
	victim := env.file(t, "www/page.php", "<?php echo 'hello';")

	start := time.Now()
	r, err := env.reportOf(t, "allow", "file", victim)

	if !errors.Is(err, errReported) || find(t, r, "File").Value != "could not be checked against the known-malware signatures" {
		t.Fatalf("err = %v, report = %+v", err, r.Items)
	}

	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v: the check waited for a server that is not there", took)
	}

	if list, _ := env.reportOf(t, "allow", "list"); list.Headline != "Nothing is allowed" {
		t.Errorf("the unchecked file was stored: %+v", list.Items)
	}
}

func TestAllowOnARemoteHostKeepsTheListLocal(t *testing.T) {
	env := newCLIEnv(t, "")
	victim := env.file(t, "x.txt", "x")

	raw, _ := os.ReadFile(env.cfgPath)
	body := strings.Replace(string(raw), "server:\n  network: unix\n", "server:\n  network: unix\n  remote_address: 127.0.0.1:1\n", 1)

	if err := os.WriteFile(env.cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := env.reportOf(t, "allow", "file", "--yes", victim)
	if err != nil {
		t.Fatalf("err = %v, report = %+v", err, r.Items)
	}

	if got := find(t, r, "Database server").Value; !strings.Contains(got, "next scan") {
		t.Errorf("database server item = %q", got)
	}
}

func mustConfig(t *testing.T, env *cliEnv) *config.Config {
	t.Helper()

	mgr, err := config.NewConfigManager(env.cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	return mgr.GetConfig()
}
